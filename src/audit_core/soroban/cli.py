"""Soroban pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main CLI
calls once. All Soroban subcommands are added here so the EVM ``cli.py`` need
only reference the pack by name, keeping the seam intact: none of the EVM phase
handlers are touched, and removing this one call removes the whole pack.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_soroban_init(args: argparse.Namespace) -> None:
    from audit_core.soroban.artefacts import init_soroban_output

    out = init_soroban_output(args.output, force=args.force)
    print(out)


def _cmd_soroban_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    fp = run_fingerprint(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_soroban_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.checks import run_findings
    from audit_core.soroban.detectors import DetectorContext
    from audit_core.soroban.source import load_contract

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_contract(program)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources]
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_soroban_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    tm = run_threat_model(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(tm, indent=2))
    print(json.dumps(tm, indent=2))


def _cmd_soroban_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)

    out_path = (output_dir / SOROBAN_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_soroban_kani(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.kani import run_kani
    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    tm_path = (output_dir / SOROBAN_DIR / "threat-model.json").resolve()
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
        pack=SOROBAN_DIR,
    )
    print(json.dumps(payload, indent=2))


def _cmd_soroban_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.soroban.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:24} {c.default_severity:6} {c.title}")


def _cmd_soroban_doctor(args: argparse.Namespace) -> None:
    from audit_core.soroban.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:20} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Soroban pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "soroban-init",
        help="Scaffold the Soroban pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_soroban_init)

    p_fp = sub.add_parser(
        "soroban-fingerprint",
        help="Fingerprint a Soroban contract (source scan) into fingerprint.json",
    )
    p_fp.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.add_argument(
        "--skip-tools", action="store_true",
        help="Source-only fingerprint; do not invoke external toolchains",
    )
    p_fp.set_defaults(func=_cmd_soroban_fingerprint)

    p_det = sub.add_parser(
        "soroban-detect",
        help="Run the Soroban static detectors over a contract into findings.json",
    )
    p_det.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_soroban_detect)

    p_tm = sub.add_parser(
        "soroban-threat-model",
        help="Build the p2 threat model (actors, trust boundaries, invariants) into threat-model.json",
    )
    p_tm.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_soroban_threat_model)

    p_exp = sub.add_parser(
        "soroban-exploit-gen",
        help="Generate Soroban testutils exploit PoC stubs from findings into exploit-prep.json",
    )
    p_exp.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_soroban_exploit_gen)

    p_kani = sub.add_parser(
        "soroban-kani",
        help="Generate Kani (p5) proof harnesses from the p2 invariants and run "
             "cargo kani into soroban/kani.json (+ harnesses under soroban/kani/)",
    )
    p_kani.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_kani.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo kani")
    p_kani.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_kani.set_defaults(func=_cmd_soroban_kani)

    p_tax = sub.add_parser(
        "soroban-taxonomy",
        help="List the Soroban vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_soroban_taxonomy)

    p_doc = sub.add_parser(
        "soroban-doctor",
        help="Report which Soroban pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_soroban_doctor)
