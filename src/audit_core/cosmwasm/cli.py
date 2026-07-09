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


def _cmd_cw_doctor(args: argparse.Namespace) -> None:
    import audit_core.cosmwasm.integrations  # noqa: F401  (registers ToolSpecs)
    from audit_core.cosmwasm.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_cw_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.integrations.build import run_build

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    print(json.dumps(run_build(contract, skip_tools=args.skip_tools), indent=2))


def _cmd_cw_check(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.integrations.cosmwasm_check import run_cosmwasm_check

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_cosmwasm_check(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / COSMWASM_DIR / "cosmwasm-check.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cw_cargo_audit(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.integrations.cargo_audit import run_cargo_audit

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_cargo_audit(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / COSMWASM_DIR / "cargo-audit.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cw_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.checks import run_findings
    from audit_core.cosmwasm.detectors import DetectorContext
    from audit_core.cosmwasm.source import load_contract

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    sources = load_contract(contract)
    ctx = DetectorContext.from_sources(contract, [(sf.path, sf.text) for sf in sources])
    payload = run_findings(ctx)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / COSMWASM_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cw_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.threat_model import run_threat_model

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_threat_model(contract)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / COSMWASM_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cw_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.exploit import run_exploit_gen

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    result = run_exploit_gen(contract, output_dir=output_dir)

    out_path = (output_dir / COSMWASM_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cw_multitest_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.dynamic.multitest import write_harness
    from audit_core.cosmwasm.fingerprint import _find_schema, _load_schema
    from audit_core.cosmwasm.schema import parse_msg_schema

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    schema = _load_schema(contract, "execute", args.schema)
    if schema is None and _find_schema(contract, "execute") is None:
        sys.exit("error: no ExecuteMsg schema found; pass --schema or run cargo schema")
    variants = parse_msg_schema(schema) if schema else []

    out_dir = (args.output_dir or (contract / "tests")).resolve()
    for p in write_harness(variants, out_dir):
        print(p)


def _cmd_cw_multitest(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.dynamic.run import run_multitest

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_multitest(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / COSMWASM_DIR / "multitest.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cw_kani(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cosmwasm.artefacts import COSMWASM_DIR
    from audit_core.cosmwasm.threat_model import run_threat_model
    from audit_core.rust_wasm.kani import run_kani

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    tm_path = (output_dir / COSMWASM_DIR / "threat-model.json").resolve()
    invariants: list[dict] = []
    if tm_path.is_file():
        try:
            invariants = json.loads(tm_path.read_text()).get("invariants", [])
        except (json.JSONDecodeError, ValueError):
            invariants = []
    if not invariants:
        invariants = run_threat_model(contract).get("invariants", [])

    payload = run_kani(
        contract,
        invariants=invariants,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        pack=COSMWASM_DIR,
    )
    print(json.dumps(payload, indent=2))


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

    p_doc = sub.add_parser(
        "cosmwasm-doctor",
        help="Report which CosmWasm pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_cw_doctor)

    p_build = sub.add_parser(
        "cosmwasm-build",
        help="Build a CosmWasm contract to Wasm",
    )
    p_build.add_argument("contract", type=Path, help="Path to the CosmWasm contract crate")
    p_build.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo")
    p_build.set_defaults(func=_cmd_cw_build)

    p_chk = sub.add_parser(
        "cosmwasm-check",
        help="Validate the compiled Wasm with cosmwasm-check into cosmwasm-check.json",
    )
    p_chk.add_argument("contract", type=Path, help="Path to the CosmWasm contract crate")
    p_chk.add_argument("--skip-tools", action="store_true", help="Do not invoke cosmwasm-check")
    p_chk.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_chk.set_defaults(func=_cmd_cw_check)

    p_ca = sub.add_parser(
        "cosmwasm-cargo-audit",
        help="Run cargo-audit over the contract crate into cargo-audit.json",
    )
    p_ca.add_argument("contract", type=Path, help="Path to the CosmWasm contract crate")
    p_ca.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo-audit")
    p_ca.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_ca.set_defaults(func=_cmd_cw_cargo_audit)

    p_det = sub.add_parser(
        "cosmwasm-detect",
        help="Run the CosmWasm static detectors over a contract into findings.json",
    )
    p_det.add_argument("contract", type=Path, help="Path to the CosmWasm contract / crate")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_cw_detect)

    p_tm = sub.add_parser(
        "cosmwasm-threat-model",
        help="Seed the p2 threat model (actors, trust boundaries, invariants) "
             "into threat-model.json",
    )
    p_tm.add_argument("contract", type=Path, help="Path to the CosmWasm contract / crate")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_cw_threat_model)

    p_xg = sub.add_parser(
        "cosmwasm-exploit-gen",
        help="Turn findings.json into runnable cw-multi-test exploit PoC stubs "
             "and seed exploit-prep.json",
    )
    p_xg.add_argument("contract", type=Path, help="Path to the CosmWasm contract / crate")
    p_xg.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_xg.set_defaults(func=_cmd_cw_exploit_gen)

    p_mg = sub.add_parser(
        "cosmwasm-multitest-gen",
        help="Generate a cw-multi-test scenario + invariant harness from the schema",
    )
    p_mg.add_argument("contract", type=Path, help="Path to the CosmWasm contract / crate")
    p_mg.add_argument("--schema", type=Path, default=None, help="Explicit ExecuteMsg schema path")
    p_mg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Harness output dir (default: <contract>/tests)",
    )
    p_mg.set_defaults(func=_cmd_cw_multitest_gen)

    p_mt = sub.add_parser(
        "cosmwasm-multitest",
        help="Run the cw-multi-test tests and ingest violations into multitest.json",
    )
    p_mt.add_argument("contract", type=Path, help="Path to the CosmWasm contract / crate")
    p_mt.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo test")
    p_mt.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_mt.set_defaults(func=_cmd_cw_multitest)

    p_kani = sub.add_parser(
        "cosmwasm-kani",
        help="Generate Kani (p5) proof harnesses from the p2 invariants and run "
             "cargo kani into cosmwasm/kani.json (+ harnesses under cosmwasm/kani/)",
    )
    p_kani.add_argument("contract", type=Path, help="Path to the CosmWasm contract / crate")
    p_kani.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo kani")
    p_kani.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_kani.set_defaults(func=_cmd_cw_kani)

    p_tax = sub.add_parser(
        "cosmwasm-taxonomy",
        help="List the CosmWasm vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_cw_taxonomy)
