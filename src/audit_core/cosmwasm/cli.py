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

    p_tax = sub.add_parser(
        "cosmwasm-taxonomy",
        help="List the CosmWasm vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_cw_taxonomy)
