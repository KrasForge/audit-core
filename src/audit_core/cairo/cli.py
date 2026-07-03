"""Cairo pack command registration.

A single ``register(subparsers)`` entry point the main CLI calls once, keeping
the seam intact.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_cairo_init(args: argparse.Namespace) -> None:
    from audit_core.cairo.artefacts import init_cairo_output

    out = init_cairo_output(args.output, force=args.force)
    print(out)


def _cmd_cairo_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.fingerprint import run_fingerprint

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    fp = run_fingerprint(contract, abi_path=args.abi)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CAIRO_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_cairo_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.cairo.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:24} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Cairo pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "cairo-init",
        help="Scaffold the Cairo pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_cairo_init)

    p_fp = sub.add_parser(
        "cairo-fingerprint",
        help="Fingerprint a Starknet contract (ABI + source) into fingerprint.json",
    )
    p_fp.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_fp.add_argument("--abi", type=Path, default=None, help="Explicit ABI JSON path")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.add_argument(
        "--skip-tools", action="store_true",
        help="Source-only fingerprint; do not invoke external toolchains",
    )
    p_fp.set_defaults(func=_cmd_cairo_fingerprint)

    p_tax = sub.add_parser(
        "cairo-taxonomy",
        help="List the Cairo/Starknet vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_cairo_taxonomy)
