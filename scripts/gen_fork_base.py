#!/usr/bin/env python3
"""Generate a fork-base registry descriptor from a cloned upstream tree.

The registry under ``src/audit_core/json/forkbases/`` is a *lineage registry*:
it records what an upstream is and where to get it, not a vendored copy of its
source. This builds one entry by reading a checkout of the upstream and
extracting each implementation contract's external surface with the very same
extractor ``match_contract`` runs against a target — typing a base's signature
list by hand is how its recorded surface drifts from what the matcher computes.

Register the *variants* an upstream ships, not just its head contract. Compound
carries ``ComptrollerG1``..``G7`` beside ``Comptroller.sol``, and a fork's true
base is usually one of those generations: with them registered, coverage picks
the right one (Based Loans resolves to ``ComptrollerG5``), which is what a
minimum-diff variant search would otherwise have to do by hand.

Usage:
    git clone --depth 200 <upstream-url> /tmp/upstream
    git -C /tmp/upstream checkout <ref-near-the-audit-date>
    python scripts/gen_fork_base.py /tmp/upstream \
        --name compound-v2 --version b9b1403 \
        --source-url https://github.com/compound-finance/compound-protocol \
        --repo-url https://github.com/compound-finance/compound-protocol.git \
        --contracts-path contracts \
        --variant-prefix Comptroller=ComptrollerG \
        --author Compound

Pick ``--version`` to identify the tree the surfaces were taken from (a short
SHA is the reproducible choice). Provenance markers are optional today — they
are recorded for the upstream-resolution step, which uses them to decide *which*
repo to fetch before any of its surfaces are known.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from audit_core.phases.p1_fingerprinting.fork_delta import (  # noqa: E402
    _contract_name,
    declares_implementation,
    extract_signatures,
)

# Below this a surface cannot be told apart from an independently-written
# contract, and `match_contract` would refuse it anyway (`_MIN_BASE_SELECTORS`).
_MIN_SIGNATURES = 5


def build_descriptor(
    tree: Path,
    contracts_path: str,
    *,
    name: str,
    version: str,
    source_url: str,
    repo_url: str,
    default_ref: str,
    provenance: dict,
    variant_prefixes: dict[str, list[str]],
) -> dict:
    root = tree / contracts_path
    if not root.is_dir():
        raise SystemExit(f"error: {root} is not a directory")

    contracts: list[dict] = []
    skipped_interfaces = 0
    skipped_small = 0
    for sol in sorted(root.rglob("*.sol")):
        text = sol.read_text(errors="ignore")
        # An interface restates a surface without carrying code, so nothing was
        # forked from it and matching one attributes lineage to a declaration
        # (#2860). Same rule the matcher applies to targets.
        if not declares_implementation(text):
            skipped_interfaces += 1
            continue
        signatures = list(extract_signatures(text))
        if len(signatures) < _MIN_SIGNATURES:
            skipped_small += 1
            continue
        contracts.append({
            "name": _contract_name(text, sol.stem),
            # The upstream path, so the delta stage knows which file to diff a
            # matched target against without re-deriving it from the name.
            "path": str(sol.relative_to(tree)),
            "signatures": signatures,
            "sourceHash": "",
        })

    print(
        f"{len(contracts)} contract(s) recorded; "
        f"skipped {skipped_interfaces} interface/abstract, "
        f"{skipped_small} under {_MIN_SIGNATURES} signatures",
        file=sys.stderr,
    )
    return {
        "name": name,
        "version": version,
        "sourceUrl": source_url,
        "repo": {
            "url": repo_url or source_url,
            "contractsPath": contracts_path,
            "defaultRef": default_ref,
        },
        "provenance": provenance,
        "variantPrefixes": variant_prefixes,
        "contracts": contracts,
    }


def _kv_list(pairs: list[str], flag: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for raw in pairs:
        key, sep, value = raw.partition("=")
        if not sep:
            raise SystemExit(f"error: {flag} expects KEY=VALUE, got {raw!r}")
        out.setdefault(key, []).append(value)
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tree", type=Path, help="checkout of the upstream repository")
    ap.add_argument("--name", required=True, help="registry base name, e.g. compound-v2")
    ap.add_argument("--version", required=True,
                    help="identifies the tree the surfaces came from (a short SHA)")
    ap.add_argument("--source-url", default="", help="human-facing upstream URL")
    ap.add_argument("--repo-url", default="", help="clone URL (defaults to --source-url)")
    ap.add_argument("--contracts-path", default="contracts",
                    help="path to the Solidity tree within the repo")
    ap.add_argument("--default-ref", default="master")
    ap.add_argument("--variant-prefix", action="append", default=[],
                    metavar="CONTRACT=PREFIX",
                    help="declared variant family, e.g. Comptroller=ComptrollerG "
                         "(repeatable)")
    ap.add_argument("--author", action="append", default=[], metavar="NAME",
                    help="NatSpec @author marker identifying this upstream (repeatable)")
    ap.add_argument("--title-pattern", action="append", default=[], metavar="REGEX")
    ap.add_argument("--import-pattern", action="append", default=[], metavar="PATH")
    ap.add_argument("--identifier", action="append", default=[], metavar="NAME",
                    help="distinctive symbol a fork is unlikely to rename (repeatable)")
    ap.add_argument("-o", "--output", type=Path, default=None,
                    help="defaults to src/audit_core/json/forkbases/<name>@<version>.json")
    args = ap.parse_args()

    provenance = {
        "authors": args.author,
        "titlePatterns": args.title_pattern,
        "importPatterns": args.import_pattern,
        "identifiers": args.identifier,
    }
    doc = build_descriptor(
        args.tree, args.contracts_path,
        name=args.name, version=args.version,
        source_url=args.source_url, repo_url=args.repo_url,
        default_ref=args.default_ref,
        provenance=provenance,
        variant_prefixes=_kv_list(args.variant_prefix, "--variant-prefix"),
    )
    out = args.output or (
        REPO_ROOT / "src" / "audit_core" / "json" / "forkbases"
        / f"{args.name}@{args.version}.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, indent=2) + "\n")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
