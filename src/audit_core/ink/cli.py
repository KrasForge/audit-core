"""ink! pack command registration."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_ink_init(args: argparse.Namespace) -> None:
    from audit_core.ink.artefacts import init_ink_output

    out = init_ink_output(args.output, force=args.force)
    print(out)


def _cmd_ink_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.fingerprint import run_fingerprint

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    fp = run_fingerprint(contract, metadata_path=args.metadata)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INK_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_ink_doctor(args: argparse.Namespace) -> None:
    import audit_core.ink.integrations  # noqa: F401  (registers ToolSpecs)
    from audit_core.ink.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_ink_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.integrations.build import run_build

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    print(json.dumps(run_build(contract, skip_tools=args.skip_tools), indent=2))


def _cmd_ink_cargo_audit(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.integrations.cargo_audit import run_cargo_audit

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_cargo_audit(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INK_DIR / "cargo-audit.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_ink_scout(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.integrations.scout import run_scout_audit

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_scout_audit(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INK_DIR / "scout.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_ink_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.checks import run_findings
    from audit_core.ink.detectors import DetectorContext
    from audit_core.ink.source import load_contract

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    sources = load_contract(contract)
    ctx = DetectorContext.from_sources(contract, [(sf.path, sf.text) for sf in sources])
    payload = run_findings(ctx)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INK_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_ink_drink_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.dynamic.drink import write_harness
    from audit_core.ink.fingerprint import _load_metadata
    from audit_core.ink.metadata import InkMessage, InkMetadata
    from audit_core.ink.source import load_contract, parse_entry_points

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    md = _load_metadata(contract, args.metadata)
    if md is None:
        # No .contract bundle: reconstruct a minimal model from the source scan.
        entries = parse_entry_points(load_contract(contract))
        from audit_core.ink.keys import ink_selector

        messages = [
            InkMessage(label=fn.name, selector=ink_selector(fn.name), mutates=fn.mutates)
            for fn in entries if fn.kind == "message"
        ]
        md = InkMetadata(contract.name, "", "", "", messages=messages)

    out_dir = (args.output_dir or (contract / "tests")).resolve()
    for p in write_harness(md, out_dir):
        print(p)


def _cmd_ink_drink(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.dynamic.run import run_drink

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_drink(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INK_DIR / "drink.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_ink_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.threat_model import run_threat_model

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    tm = run_threat_model(contract, metadata_path=args.metadata)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / INK_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(tm, indent=2))
    print(json.dumps(tm, indent=2))


def _cmd_ink_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.exploit import run_exploit_gen

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(
        contract, metadata_path=args.metadata, output_dir=output_dir,
    )

    out_path = (output_dir / INK_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_ink_kani(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ink.artefacts import INK_DIR
    from audit_core.ink.threat_model import run_threat_model
    from audit_core.rust_wasm.kani import run_kani

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    tm_path = (output_dir / INK_DIR / "threat-model.json").resolve()
    invariants: list[dict] = []
    if tm_path.is_file():
        try:
            invariants = json.loads(tm_path.read_text()).get("invariants", [])
        except (json.JSONDecodeError, ValueError):
            invariants = []
    if not invariants:
        invariants = run_threat_model(contract, metadata_path=args.metadata).get("invariants", [])

    payload = run_kani(
        contract,
        invariants=invariants,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        pack=INK_DIR,
    )
    print(json.dumps(payload, indent=2))


def _cmd_ink_run(args: argparse.Namespace) -> None:
    """Run the whole ink! pack pipeline over a contract with one command.

    Each step is isolated in its own ``try``/``except`` so a failure in one
    stage is logged and the pipeline continues with the next stage. Artefacts
    are written under ``<output-dir>/ink/`` exactly as the individual
    subcommands write them, and a human summary is printed at the end.
    """
    import sys

    from audit_core.ink.artefacts import INK_DIR, init_ink_output
    from audit_core.ink.checks import run_findings
    from audit_core.ink.detectors import DetectorContext
    from audit_core.ink.exploit import run_exploit_gen
    from audit_core.ink.fingerprint import run_fingerprint
    from audit_core.ink.source import load_contract
    from audit_core.ink.threat_model import run_threat_model
    from audit_core.rust_wasm.kani import run_kani

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = (args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)).resolve()
    ink_out = output_dir / INK_DIR

    written: list[str] = []
    errors: list[str] = []
    findings_payload: dict = {}
    kani_payload: dict = {}

    def _write(name: str, payload: dict) -> None:
        out_path = ink_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    def _step(label: str, fn: object) -> None:
        try:
            fn()  # type: ignore[operator]
        except Exception as exc:  # noqa: BLE001  (log + continue by design)
            errors.append(f"{label}: {exc}")
            print(f"[ink-run] step '{label}' failed: {exc}", file=sys.stderr)

    def _init() -> None:
        init_ink_output(output_dir)

    def _fingerprint() -> None:
        _write("fingerprint.json", run_fingerprint(contract, metadata_path=args.metadata))

    def _threat_model() -> None:
        _write(
            "threat-model.json",
            run_threat_model(contract, metadata_path=args.metadata),
        )

    def _detect() -> None:
        nonlocal findings_payload
        sources = load_contract(contract)
        ctx = DetectorContext.from_sources(
            contract, [(sf.path, sf.text) for sf in sources],
        )
        findings_payload = run_findings(ctx)
        _write("findings.json", findings_payload)

    def _exploit() -> None:
        payload = run_exploit_gen(
            contract,
            findings_payload or None,
            metadata_path=args.metadata,
            output_dir=output_dir,
        )
        _write("exploit-prep.json", payload)

    def _prover() -> None:
        nonlocal kani_payload
        invariants: list[dict] = []
        tm_path = ink_out / "threat-model.json"
        if tm_path.is_file():
            try:
                invariants = json.loads(tm_path.read_text()).get("invariants", [])
            except (json.JSONDecodeError, ValueError):
                invariants = []
        kani_payload = run_kani(
            contract,
            invariants=invariants,
            output_dir=output_dir,
            skip_tools=args.skip_tools,
            pack=INK_DIR,
        )
        written.append("kani.json")

    def _bridge() -> None:
        from audit_core.pack_bridge import bridge_findings

        _write(
            "validated-findings.json",
            bridge_findings(findings_payload, pack=INK_DIR),
        )

    _step("init", _init)
    _step("fingerprint", _fingerprint)
    _step("threat-model", _threat_model)
    _step("detect", _detect)
    _step("exploit-gen", _exploit)
    _step("ink-kani", _prover)
    if not args.no_bridge:
        _step("bridge", _bridge)

    counts = findings_payload.get("counts", {}) if findings_payload else {}
    kani_available = bool(kani_payload.get("available"))

    print("ink-run summary")
    print(f"  contract:   {contract}")
    print(f"  output:     {ink_out}")
    print(f"  artefacts:  {', '.join(written) if written else '(none)'}")
    print(
        "  findings:   "
        + ", ".join(f"{sev}={counts.get(sev, 0)}"
                    for sev in ("high", "medium", "low", "info"))
    )
    print(f"  kani binary: {'available' if kani_available else 'missing'}"
          f"{' (skipped)' if args.skip_tools else ''}")
    if errors:
        print(f"  steps failed: {len(errors)}")
        for err in errors:
            print(f"    - {err}")

    print(json.dumps({
        "contract": str(contract),
        "outputDir": str(ink_out),
        "artefacts": written,
        "counts": counts,
        "kaniAvailable": kani_available,
        "errors": errors,
    }, indent=2))


def _cmd_ink_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.ink.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:28} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the ink! pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "ink-init",
        help="Scaffold the ink! pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_ink_init)

    p_fp = sub.add_parser(
        "ink-fingerprint",
        help="Fingerprint an ink! contract (.contract + source) into fingerprint.json",
    )
    p_fp.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_fp.add_argument("--metadata", type=Path, default=None, help="Explicit .contract path")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.add_argument(
        "--skip-tools", action="store_true",
        help="Source-only fingerprint; do not invoke external toolchains",
    )
    p_fp.set_defaults(func=_cmd_ink_fingerprint)

    p_doc = sub.add_parser(
        "ink-doctor",
        help="Report which ink! pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_ink_doctor)

    p_build = sub.add_parser(
        "ink-build",
        help="Build an ink! contract with cargo-contract",
    )
    p_build.add_argument("contract", type=Path, help="Path to the ink! contract crate")
    p_build.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo-contract")
    p_build.set_defaults(func=_cmd_ink_build)

    p_ca = sub.add_parser(
        "ink-cargo-audit",
        help="Run cargo-audit over the contract crate into cargo-audit.json",
    )
    p_ca.add_argument("contract", type=Path, help="Path to the ink! contract crate")
    p_ca.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo-audit")
    p_ca.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_ca.set_defaults(func=_cmd_ink_cargo_audit)

    p_scout = sub.add_parser(
        "ink-scout",
        help="Run CoinFabrik Scout static analysis (cargo scout-audit) into scout.json",
    )
    p_scout.add_argument("contract", type=Path, help="Path to the ink! contract crate")
    p_scout.add_argument("--skip-tools", action="store_true", help="Do not invoke scout")
    p_scout.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_scout.set_defaults(func=_cmd_ink_scout)

    p_det = sub.add_parser(
        "ink-detect",
        help="Run the ink! static detectors over a contract into findings.json",
    )
    p_det.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_ink_detect)

    p_dg = sub.add_parser(
        "ink-drink-gen",
        help="Generate a drink! scenario + invariant harness from the metadata",
    )
    p_dg.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_dg.add_argument("--metadata", type=Path, default=None, help="Explicit .contract path")
    p_dg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Harness output dir (default: <contract>/tests)",
    )
    p_dg.set_defaults(func=_cmd_ink_drink_gen)

    p_drink = sub.add_parser(
        "ink-drink",
        help="Run the drink! tests and ingest violations into drink.json",
    )
    p_drink.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_drink.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo test")
    p_drink.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_drink.set_defaults(func=_cmd_ink_drink)

    p_tm = sub.add_parser(
        "ink-threat-model",
        help="Build the ink! p2 threat model (actors, trust boundaries, "
             "invariants) into threat-model.json",
    )
    p_tm.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_tm.add_argument("--metadata", type=Path, default=None, help="Explicit .contract path")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_ink_threat_model)

    p_exp = sub.add_parser(
        "ink-exploit-gen",
        help="Scaffold ink! exploit PoC (#[ink::test]) stubs from findings.json "
             "into exploit-prep.json",
    )
    p_exp.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_exp.add_argument("--metadata", type=Path, default=None, help="Explicit .contract path")
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_ink_exploit_gen)

    p_kani = sub.add_parser(
        "ink-kani",
        help="Generate Kani (p5) proof harnesses from the p2 invariants and run "
             "cargo kani into ink/kani.json (+ harnesses under ink/kani/)",
    )
    p_kani.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_kani.add_argument("--metadata", type=Path, default=None, help="Explicit .contract path")
    p_kani.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo kani")
    p_kani.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_kani.set_defaults(func=_cmd_ink_kani)

    p_run = sub.add_parser(
        "ink-run",
        help="Run the whole ink! pack pipeline (fingerprint -> threat-model -> "
             "detect -> exploit-gen -> kani prover -> bridge) with one command",
    )
    p_run.add_argument("contract", type=Path, help="Path to the ink! contract / crate")
    p_run.add_argument("--metadata", type=Path, default=None, help="Explicit .contract path")
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", dest="skip_tools", action="store_true", default=True,
        help="Skip external prover tools (cargo kani); on by default for a "
             "fast, hermetic run",
    )
    p_run.add_argument(
        "--no-bridge", action="store_true",
        help="Do not fold findings into validated-findings.json via the pack bridge",
    )
    p_run.set_defaults(func=_cmd_ink_run)

    p_tax = sub.add_parser(
        "ink-taxonomy",
        help="List the ink! vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_ink_taxonomy)
