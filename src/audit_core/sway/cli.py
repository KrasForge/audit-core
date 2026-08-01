"""Sway pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main CLI
calls once. All Sway subcommands are added here so the main ``cli.py`` need
only reference the pack by name, keeping the seam intact.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
SWAY_DIR = "sway"


def _cmd_sway_init(args: argparse.Namespace) -> None:
    from audit_core.sway.artefacts import init_sway_output

    out = init_sway_output(args.output, force=args.force)
    print(out)


def _cmd_sway_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    fp = run_fingerprint(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SWAY_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_sway_doctor(args: argparse.Namespace) -> None:
    import audit_core.sway.integrations.build  # noqa: F401  (registers ToolSpecs)
    import audit_core.sway.integrations.cargo_audit  # noqa: F401
    from audit_core.sway.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_sway_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.integrations.build import run_build

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_build(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SWAY_DIR / "build.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_sway_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.checks import run_findings
    from audit_core.sway.detectors import DetectorContext
    from audit_core.sway.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_program(program)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources]
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SWAY_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_sway_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    payload = run_threat_model(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SWAY_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_sway_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)

    out_path = (output_dir / SWAY_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_sway_dynamic(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.dynamic.run import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_dynamic(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SWAY_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_sway_prove(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.prove import write_harness
    from audit_core.sway.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    invariants = [
        i for i in run_threat_model(program).get("invariants", []) if isinstance(i, dict)
    ]
    out_dir = (args.output_dir or (program / "tests")).resolve()
    for p in write_harness(invariants, out_dir):
        print(p)


def _cmd_sway_abi(args: argparse.Namespace) -> None:
    import sys

    from audit_core.sway.abi import load_abi

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    abi = load_abi(program, args.path)
    if abi is not None:
        payload = abi.to_dict()
    else:
        payload = {
            "program_type": "", "functions": [], "configurables": [],
            "note": "no forc ABI (out/*/<name>-abi.json) found: run `forc build` first",
        }

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SWAY_DIR / "abi.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_sway_run(args: argparse.Namespace) -> None:
    """One-command pipeline: init -> fingerprint -> threat-model -> detect ->
    build -> cargo-audit -> exploit-gen -> bridge.

    Each step is isolated in its own try/except so a failure is logged and the
    pipeline continues. All artefacts land under ``<output_dir>/sway/``.
    Tool-invoking steps (build, cargo-audit) skip external tools by default
    for a fast one-command run and degrade gracefully when a binary is absent.
    """
    import sys

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    pack_out = (output_dir / SWAY_DIR).resolve()
    skip_tools = bool(getattr(args, "skip_tools", True))

    written: list[str] = []
    errors: list[str] = []

    def _step(name: str) -> None:
        print(f"[sway-run] {name}", file=sys.stderr)

    def _write(name: str, payload: object) -> None:
        out_path = pack_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    # 1. init — scaffold blank artefact templates into the output tree.
    try:
        _step("init")
        from audit_core.sway.artefacts import init_sway_output

        init_sway_output(output_dir)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"init: {exc}")
        print(f"[sway-run] init failed: {exc}", file=sys.stderr)

    # 1b. fingerprint — program-kind + ABI/storage detection + exported methods.
    try:
        _step("fingerprint")
        from audit_core.sway.fingerprint import run_fingerprint

        _write("fingerprint.json", run_fingerprint(program))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"fingerprint: {exc}")
        print(f"[sway-run] fingerprint failed: {exc}", file=sys.stderr)

    # 2. threat-model (p2)
    try:
        _step("threat-model")
        from audit_core.sway.threat_model import run_threat_model

        _write("threat-model.json", run_threat_model(program))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"threat-model: {exc}")
        print(f"[sway-run] threat-model failed: {exc}", file=sys.stderr)

    # 3. detect (findings source scan)
    findings_payload: dict = {}
    try:
        _step("detect")
        from audit_core.sway.checks import run_findings
        from audit_core.sway.detectors import DetectorContext
        from audit_core.sway.source import load_program

        sources = load_program(program)
        ctx = DetectorContext.from_sources(
            program, [(sf.path, sf.text) for sf in sources]
        )
        findings_payload = run_findings(ctx)
        _write("findings.json", findings_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"detect: {exc}")
        print(f"[sway-run] detect failed: {exc}", file=sys.stderr)

    # 3b. build — the companion Rust test-harness build (tool skipped by default).
    try:
        _step("build")
        from audit_core.sway.integrations.build import run_build

        _write("build.json", run_build(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"build: {exc}")
        print(f"[sway-run] build failed: {exc}", file=sys.stderr)

    # 3c. cargo-audit — RustSec advisories over the companion Rust harness.
    try:
        _step("cargo-audit")
        from audit_core.sway.integrations.cargo_audit import run_cargo_audit

        _write("cargo-audit.json", run_cargo_audit(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"cargo-audit: {exc}")
        print(f"[sway-run] cargo-audit failed: {exc}", file=sys.stderr)

    # 4. exploit-gen (p6)
    try:
        _step("exploit-gen")
        from audit_core.sway.exploit import run_exploit_gen

        exp_payload = run_exploit_gen(program, output_dir=output_dir)
        _write("exploit-prep.json", exp_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"exploit-gen: {exc}")
        print(f"[sway-run] exploit-gen failed: {exc}", file=sys.stderr)

    # 5. bridge findings into the engine's validated-findings shape (p7 seam).
    try:
        _step("bridge")
        from audit_core.pack_bridge import bridge_findings

        bridged = bridge_findings(findings_payload, pack=SWAY_DIR)
        _write("validated-findings.json", bridged)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"bridge: {exc}")
        print(f"[sway-run] bridge failed: {exc}", file=sys.stderr)

    counts = findings_payload.get("counts", {}) if isinstance(findings_payload, dict) else {}
    summary = {
        "pack": SWAY_DIR,
        "program": str(program),
        "outputDir": str(pack_out),
        "artefacts": sorted(set(written)),
        "findingCounts": counts,
        "errors": errors,
    }
    _write("run-summary.json", summary)
    print(json.dumps(summary, indent=2))


def _cmd_sway_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.sway.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:26} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Sway pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "sway-init",
        help="Scaffold the sway pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_sway_init)

    p_fp = sub.add_parser(
        "sway-fingerprint",
        help="Fingerprint a Sway program (program kind, ABI methods, storage, "
             "Forc.toml deps) into fingerprint.json",
    )
    p_fp.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.set_defaults(func=_cmd_sway_fingerprint)

    p_doc = sub.add_parser(
        "sway-doctor",
        help="Report which sway pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_sway_doctor)

    p_build = sub.add_parser(
        "sway-build",
        help="Build the companion Rust test-harness crate (cargo build) into "
             "build.json",
    )
    p_build.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_build.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_build.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke cargo; only report existing artefacts",
    )
    p_build.set_defaults(func=_cmd_sway_build)

    p_det = sub.add_parser(
        "sway-detect",
        help="Run the sway static detectors over a program into findings.json",
    )
    p_det.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_sway_detect)

    p_tm = sub.add_parser(
        "sway-threat-model",
        help="Build the sway p2 threat model over a program into threat-model.json",
    )
    p_tm.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_sway_threat_model)

    p_exp = sub.add_parser(
        "sway-exploit-gen",
        help=(
            "Generate p6 exploit-PoC scaffolds from findings.json into "
            "sway/exploit-prep.json (+ Sway #[test] stubs under sway/exploits/)"
        ),
    )
    p_exp.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_sway_exploit_gen)

    p_dyn = sub.add_parser(
        "sway-dynamic",
        help="Run forc test and ingest failed tests / reverts into dynamic.json",
    )
    p_dyn.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_dyn.add_argument("--skip-tools", action="store_true", help="Do not invoke forc test")
    p_dyn.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_dyn.set_defaults(func=_cmd_sway_dynamic)

    p_prove = sub.add_parser(
        "sway-prove",
        help=(
            "Generate Sway #[test] invariant property-harnesses from the p2 threat "
            "model (the pragmatic prover substitute, as Sway has no formal prover)"
        ),
    )
    p_prove.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_prove.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory to write the harness scaffold to (default: <program>/tests)",
    )
    p_prove.set_defaults(func=_cmd_sway_prove)

    p_abi = sub.add_parser(
        "sway-abi",
        help="Parse the forc ABI JSON (exported functions + types) into abi.json",
    )
    p_abi.add_argument("program", type=Path, help="Path to the Sway program or workspace")
    p_abi.add_argument(
        "--path", type=Path, default=None,
        help="Path to the *-abi.json (default: auto-discover under out/)",
    )
    p_abi.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_abi.set_defaults(func=_cmd_sway_abi)

    p_run = sub.add_parser(
        "sway-run",
        help=(
            "One-command pipeline: init -> fingerprint -> threat-model -> "
            "detect -> build -> cargo-audit -> exploit-gen -> bridge, writing "
            "all artefacts under sway/"
        ),
    )
    p_run.add_argument(
        "program", type=Path, help="Path to the Sway program or workspace"
    )
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", dest="skip_tools", action="store_true", default=True,
        help="Skip invoking cargo for the companion test harness (default: "
             "skipped for a fast run)",
    )
    p_run.set_defaults(func=_cmd_sway_run)

    p_tax = sub.add_parser(
        "sway-taxonomy",
        help="List the sway vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_sway_taxonomy)
