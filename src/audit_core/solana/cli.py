"""Solana pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main
CLI calls once. All Solana subcommands are added here so the EVM ``cli.py`` need
only reference the pack by name, keeping the seam intact: none of the EVM phase
handlers are touched, and removing this one call removes the whole pack.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_solana_init(args: argparse.Namespace) -> None:
    from audit_core.solana.artefacts import init_solana_output

    out = init_solana_output(args.output, force=args.force)
    print(out)


def _cmd_solana_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.solana.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:28} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Solana pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "solana-init",
        help="Scaffold the Solana pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_solana_init)

    p_tax = sub.add_parser(
        "solana-taxonomy",
        help="List the Solana/Anchor vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_solana_taxonomy)
