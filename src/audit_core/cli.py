"""audit-core command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _cmd_environment_setup(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        run_environment_setup,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    scope: dict = {}
    scope_path = args.scope or repo / "scope.json"
    if scope_path.exists():
        try:
            scope = json.loads(scope_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read scope.json: {exc}", file=sys.stderr)

    provenance: dict = {}
    prov_path = args.provenance or repo / "provenance.json"
    if prov_path.exists():
        try:
            provenance = json.loads(prov_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(
                f"warning: failed to read provenance.json: {exc}", file=sys.stderr
            )

    env = run_environment_setup(
        repo,
        scope,
        provenance,
        skip_tests=args.skip_tests,
        skip_coverage=args.skip_coverage,
    )

    out_path = args.output or repo / "environment.json"
    out_path.write_text(json.dumps(env.to_dict(), indent=2) + "\n")
    print(json.dumps(env.to_dict(), indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="audit-core",
        description="Web3 security automation framework",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ── 1.1 environment-setup ───────────────────────────────────────────
    p_env = sub.add_parser(
        "environment-setup",
        aliases=["env"],
        help="Phase 1.1 — build, test, coverage → environment.json",
    )
    p_env.add_argument("repo", type=Path, help="Path to the target repository")
    p_env.add_argument("--scope", type=Path, default=None)
    p_env.add_argument("--provenance", type=Path, default=None)
    p_env.add_argument("--output", type=Path, default=None)
    p_env.add_argument("--skip-tests", action="store_true")
    p_env.add_argument("--skip-coverage", action="store_true")
    p_env.set_defaults(func=_cmd_environment_setup)

    args = parser.parse_args()
    args.func(args)
