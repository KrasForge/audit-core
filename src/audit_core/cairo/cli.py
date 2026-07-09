"""Cairo pack command registration.

A single ``register(subparsers)`` entry point the main CLI calls once, keeping
the seam intact.
"""

from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"

_log = logging.getLogger(__name__)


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


def _cmd_cairo_doctor(args: argparse.Namespace) -> None:
    import audit_core.cairo.integrations  # noqa: F401  (registers ToolSpecs)
    from audit_core.cairo.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_cairo_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.integrations.build import run_build

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    print(json.dumps(run_build(contract, skip_tools=args.skip_tools), indent=2))


def _cmd_cairo_caracal(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.integrations.caracal import run_caracal

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_caracal(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CAIRO_DIR / "caracal.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cairo_amarna(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.integrations.amarna import run_amarna

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_amarna(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CAIRO_DIR / "amarna.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cairo_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.checks import run_findings
    from audit_core.cairo.detectors import DetectorContext
    from audit_core.cairo.source import detect_edition, load_contract

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    sources = load_contract(contract)
    edition = args.edition or detect_edition(sources)
    ctx = DetectorContext.from_sources(
        contract, [(sf.path, sf.text) for sf in sources], edition
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CAIRO_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cairo_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.threat_model import run_threat_model

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    tm = run_threat_model(contract, abi_path=args.abi)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CAIRO_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(tm, indent=2))
    print(json.dumps(tm, indent=2))


def _cmd_cairo_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.exploit import run_exploit_gen

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(contract, output_dir=output_dir, abi_path=args.abi)

    out_path = (output_dir / CAIRO_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cairo_snforge_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.dynamic.snforge import write_harness
    from audit_core.cairo.fingerprint import _load_abi

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    abi = _load_abi(contract, args.abi)
    if abi is None:
        sys.exit("error: no ABI found; pass --abi or build the contract first")

    out_dir = (args.output_dir or (contract / "tests")).resolve()
    for p in write_harness(abi, out_dir):
        print(p)


def _cmd_cairo_prove(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.dynamic.prover import run_prover
    from audit_core.cairo.threat_model import run_threat_model

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)

    # Prefer the pack's already-built threat-model.json invariants; fall back to
    # a fresh threat-model run when the artefact is absent or unreadable.
    invariants: list | None = None
    tm_path = (output_dir / CAIRO_DIR / "threat-model.json").resolve()
    if tm_path.is_file():
        try:
            tm = json.loads(tm_path.read_text())
        except (OSError, ValueError):
            tm = None
        if isinstance(tm, dict) and isinstance(tm.get("invariants"), list):
            invariants = tm["invariants"]
    if invariants is None:
        invariants = list(run_threat_model(contract).get("invariants") or [])

    payload = run_prover(
        contract, invariants=invariants, output_dir=output_dir,
        skip_tools=args.skip_tools,
    )

    out_path = (output_dir / CAIRO_DIR / "cairo-prover.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cairo_dynamic(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR
    from audit_core.cairo.dynamic.run import run_dynamic

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")
    result = run_dynamic(contract, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CAIRO_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cairo_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.cairo.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:24} {c.default_severity:6} {c.title}")


def _cmd_cairo_run(args: argparse.Namespace) -> None:
    """One-command Cairo pipeline: init → fingerprint → threat-model → detect →
    exploit-gen → prover → findings bridge.

    Every step is isolated in its own ``try/except`` so a failure in one stage
    is logged and the pipeline continues, mirroring the individual subcommands
    and reusing the exact same functions they call.
    """
    import sys

    from audit_core.cairo.artefacts import CAIRO_DIR, init_cairo_output

    contract = args.contract.resolve()
    if not contract.is_dir():
        sys.exit(f"error: {contract} is not a directory")

    output_dir = (args.output_dir or (contract / _DEFAULT_OUTPUT_DIR)).resolve()
    cairo_out = (output_dir / CAIRO_DIR).resolve()

    artefacts_written: list[str] = []
    findings_payload: dict | None = None
    invariants: list | None = None
    prover_payload: dict | None = None

    def _write(name: str, payload: dict) -> None:
        out_path = cairo_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        artefacts_written.append(name)

    # 1. init — scaffold the output tree.
    try:
        init_cairo_output(output_dir)
    except Exception as exc:  # noqa: BLE001 - log + continue
        _log.warning("cairo-run: init failed: %s", exc)

    # 2. fingerprint.
    try:
        from audit_core.cairo.fingerprint import run_fingerprint

        _write("fingerprint.json", run_fingerprint(contract, abi_path=args.abi))
    except Exception as exc:  # noqa: BLE001 - log + continue
        _log.warning("cairo-run: fingerprint failed: %s", exc)

    # 3. threat model.
    try:
        from audit_core.cairo.threat_model import run_threat_model

        tm = run_threat_model(contract, abi_path=args.abi)
        _write("threat-model.json", tm)
        if isinstance(tm.get("invariants"), list):
            invariants = tm["invariants"]
    except Exception as exc:  # noqa: BLE001 - log + continue
        _log.warning("cairo-run: threat-model failed: %s", exc)

    # 4. detect — static findings.
    try:
        from audit_core.cairo.checks import run_findings
        from audit_core.cairo.detectors import DetectorContext
        from audit_core.cairo.source import detect_edition, load_contract

        sources = load_contract(contract)
        edition = detect_edition(sources)
        ctx = DetectorContext.from_sources(
            contract, [(sf.path, sf.text) for sf in sources], edition
        )
        findings_payload = run_findings(ctx)
        _write("findings.json", findings_payload)
    except Exception as exc:  # noqa: BLE001 - log + continue
        _log.warning("cairo-run: detect failed: %s", exc)

    # 5. exploit generation (reads findings.json from disk).
    try:
        from audit_core.cairo.exploit import run_exploit_gen

        payload = run_exploit_gen(contract, output_dir=output_dir, abi_path=args.abi)
        _write("exploit-prep.json", payload)
    except Exception as exc:  # noqa: BLE001 - log + continue
        _log.warning("cairo-run: exploit-gen failed: %s", exc)

    # 6. prover (cairo-prove). Stays tool-light in the one-command runner:
    # skip_tools defaults to True so snforge is never shelled out; passing
    # --skip-tools keeps that behaviour explicit.
    skip_prover_tools = True
    if args.skip_tools:
        _log.debug("cairo-run: --skip-tools set; prover runs harness-only")
    try:
        from audit_core.cairo.dynamic.prover import run_prover
        from audit_core.cairo.threat_model import run_threat_model

        prover_invariants = invariants
        if prover_invariants is None:
            prover_invariants = list(run_threat_model(contract).get("invariants") or [])
        prover_payload = run_prover(
            contract, invariants=prover_invariants, output_dir=output_dir,
            skip_tools=skip_prover_tools,
        )
        _write("cairo-prover.json", prover_payload)
    except Exception as exc:  # noqa: BLE001 - log + continue
        _log.warning("cairo-run: prover failed: %s", exc)

    # 7. bridge the pack findings into the engine validated-findings shape.
    try:
        from audit_core.pack_bridge import bridge_findings

        if findings_payload is not None:
            bridged = bridge_findings(findings_payload, pack="cairo")
            _write("validated-findings.json", bridged)
    except Exception as exc:  # noqa: BLE001 - log + continue
        _log.warning("cairo-run: findings bridge failed: %s", exc)

    # ── summary ─────────────────────────────────────────────────────────────
    counts = (findings_payload or {}).get("counts") or {}
    tools_available: list[str] = []
    if isinstance(prover_payload, dict) and prover_payload.get("available"):
        tools_available.append("snforge")

    print(f"cairo-run: {contract}")
    print(f"  output: {cairo_out}")
    print(f"  artefacts ({len(artefacts_written)}): {', '.join(artefacts_written) or '-'}")
    if counts:
        by_sev = ", ".join(f"{sev}={counts.get(sev, 0)}" for sev in
                           ("critical", "high", "medium", "low", "info")
                           if sev in counts)
        print(f"  findings: {by_sev}")
    else:
        print("  findings: none")
    print(f"  tools available: {', '.join(tools_available) or 'none'}")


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

    p_doc = sub.add_parser(
        "cairo-doctor",
        help="Report which Cairo pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_cairo_doctor)

    p_build = sub.add_parser(
        "cairo-build",
        help="Build a Cairo package with scarb",
    )
    p_build.add_argument("contract", type=Path, help="Path to the Cairo package")
    p_build.add_argument("--skip-tools", action="store_true", help="Do not invoke scarb")
    p_build.set_defaults(func=_cmd_cairo_build)

    p_car = sub.add_parser(
        "cairo-caracal",
        help="Run Caracal (Cairo 1) static analysis into caracal.json",
    )
    p_car.add_argument("contract", type=Path, help="Path to the Cairo package")
    p_car.add_argument("--skip-tools", action="store_true", help="Do not invoke Caracal")
    p_car.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_car.set_defaults(func=_cmd_cairo_caracal)

    p_am = sub.add_parser(
        "cairo-amarna",
        help="Run amarna (Cairo 0) static analysis into amarna.json",
    )
    p_am.add_argument("contract", type=Path, help="Path to the Cairo 0 sources")
    p_am.add_argument("--skip-tools", action="store_true", help="Do not invoke amarna")
    p_am.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_am.set_defaults(func=_cmd_cairo_amarna)

    p_det = sub.add_parser(
        "cairo-detect",
        help="Run the Cairo static detectors over a contract into findings.json",
    )
    p_det.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_det.add_argument("--edition", default=None, help="Force edition (cairo1/cairo0)")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_cairo_detect)

    p_tm = sub.add_parser(
        "cairo-threat-model",
        help="Build the Cairo/Starknet p2 threat model into threat-model.json",
    )
    p_tm.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_tm.add_argument("--abi", type=Path, default=None, help="Explicit ABI JSON path")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_cairo_threat_model)

    p_sg = sub.add_parser(
        "cairo-snforge-gen",
        help="Generate a snforge fuzz + invariant harness from the ABI",
    )
    p_sg.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_sg.add_argument("--abi", type=Path, default=None, help="Explicit ABI JSON path")
    p_sg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Harness output dir (default: <contract>/tests)",
    )
    p_sg.set_defaults(func=_cmd_cairo_snforge_gen)

    p_xg = sub.add_parser(
        "cairo-exploit-gen",
        help="Scaffold snforge exploit PoCs from findings.json into exploit-prep.json",
    )
    p_xg.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_xg.add_argument("--abi", type=Path, default=None, help="Explicit ABI JSON path")
    p_xg.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_xg.set_defaults(func=_cmd_cairo_exploit_gen)

    p_prove = sub.add_parser(
        "cairo-prove",
        help="Generate + run snforge property harnesses for the p2 invariants "
             "into cairo-prover.json",
    )
    p_prove.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_prove.add_argument(
        "--skip-tools", action="store_true", help="Generate harnesses but do not invoke snforge",
    )
    p_prove.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_prove.set_defaults(func=_cmd_cairo_prove)

    p_dyn = sub.add_parser(
        "cairo-dynamic",
        help="Run snforge + Caracal and fold results into dynamic.json",
    )
    p_dyn.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_dyn.add_argument("--skip-tools", action="store_true", help="Do not invoke tooling")
    p_dyn.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_dyn.set_defaults(func=_cmd_cairo_dynamic)

    p_run = sub.add_parser(
        "cairo-run",
        help="One-command Cairo pipeline: init → fingerprint → threat-model → "
             "detect → exploit-gen → cairo-prove → findings bridge",
    )
    p_run.add_argument("contract", type=Path, help="Path to the Cairo contract / package")
    p_run.add_argument("--abi", type=Path, default=None, help="Explicit ABI JSON path")
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <contract>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", action="store_true",
        help="Keep the pipeline tool-light; do not invoke external toolchains",
    )
    p_run.set_defaults(func=_cmd_cairo_run)

    p_tax = sub.add_parser(
        "cairo-taxonomy",
        help="List the Cairo/Starknet vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_cairo_taxonomy)
