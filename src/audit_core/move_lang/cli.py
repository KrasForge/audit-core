"""Move pack command registration.

A single ``register(subparsers)`` entry point the main CLI calls once, keeping
the seam intact: no EVM phase handler is touched, and removing the one call
removes the whole pack.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_move_init(args: argparse.Namespace) -> None:
    from audit_core.move_lang.artefacts import init_move_output

    out = init_move_output(args.output, force=args.force)
    print(out)


def _cmd_move_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.fingerprint import run_fingerprint

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")
    fp = run_fingerprint(package)

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / MOVE_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_move_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.move_lang.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:24} {c.default_severity:6} [{c.chain:6}] {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Move pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "move-init",
        help="Scaffold the Move pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_move_init)

    p_fp = sub.add_parser(
        "move-fingerprint",
        help="Fingerprint a Move package (Aptos/Sui) into fingerprint.json",
    )
    p_fp.add_argument("package", type=Path, help="Path to the Move package")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.add_argument(
        "--skip-tools", action="store_true",
        help="Source-only fingerprint; do not invoke external toolchains",
    )
    p_fp.set_defaults(func=_cmd_move_fingerprint)

    p_tax = sub.add_parser(
        "move-taxonomy",
        help="List the Move (Aptos/Sui) vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_move_taxonomy)
