"""CosmWasm pack command registration."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_cw_init(args: argparse.Namespace) -> None:
    from audit_core.cosmwasm.artefacts import init_cosmwasm_output

    out = init_cosmwasm_output(args.output, force=args.force)
    print(out)


def _cmd_cw_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.fingerprint import run_fingerprint

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    fp = run_fingerprint(contract)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / COSMWASM_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_cw_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.cosmwasm.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:22} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the CosmWasm pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "cosmwasm-init",
        help="Scaffold the CosmWasm pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_cw_init)

    p_fp = sub.add_parser(
        "cosmwasm-fingerprint",
        help="Fingerprint a CosmWasm contract (schema + source) into fingerprint.json",
    )
    p_fp.add_argument("contract", type=Path, help="Path to the CosmWasm contract crate")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.add_argument(
        "--skip-tools", action="store_true",
        help="Source-only fingerprint; do not invoke external toolchains",
    )
    p_fp.set_defaults(func=_cmd_cw_fingerprint)

    p_tax = sub.add_parser(
        "cosmwasm-taxonomy",
        help="List the CosmWasm vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_cw_taxonomy)
