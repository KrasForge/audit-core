"""TON pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main CLI
calls once. All TON subcommands are added here so the main ``cli.py`` need only
reference the pack by name, keeping the seam intact.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
TON_DIR = "ton"


def _cmd_ton_init(args: argparse.Namespace) -> None:
    from audit_core.ton.artefacts import init_ton_output

    out = init_ton_output(args.output, force=args.force)
    print(out)


def _cmd_ton_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    fp = run_fingerprint(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / TON_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_ton_doctor(args: argparse.Namespace) -> None:
    import audit_core.ton.integrations.build  # noqa: F401  (registers ToolSpecs)
    import audit_core.ton.integrations.cargo_audit  # noqa: F401
    import audit_core.ton.integrations.misti  # noqa: F401
    from audit_core.ton.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t.get("installHint"):
            print(f"          install: {t['installHint']}")


def _cmd_ton_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.integrations.build import run_build

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_build(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / TON_DIR / "build.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_ton_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.checks import run_findings
    from audit_core.ton.detectors import DetectorContext
    from audit_core.ton.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_program(program)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources]
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / TON_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_ton_misti(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.integrations.misti import run_misti

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_misti(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / TON_DIR / "misti.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_ton_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    payload = run_threat_model(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / TON_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_ton_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)

    out_path = (output_dir / TON_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_ton_dynamic(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.dynamic.sandbox import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_dynamic(program, output_dir=output_dir, skip_tools=args.skip_tools)

    out_path = (output_dir / TON_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_ton_sandbox_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.dynamic.sandbox import write_harness
    from audit_core.ton.fingerprint import run_fingerprint
    from audit_core.ton.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    invariants = [
        i for i in run_threat_model(program).get("invariants", []) if isinstance(i, dict)
    ]
    fp = run_fingerprint(program)
    entrypoints = [
        str(e.get("name", ""))
        for e in fp.get("entryPoints", [])
        if isinstance(e, dict) and e.get("name")
    ]

    out_dir = (args.output_dir or (program / "tests")).resolve()
    written = write_harness(invariants, out_dir, entrypoints)
    for p in written:
        print(p)
    if not written:
        print("no invariants found in the threat model, so there is nothing to generate")


def _cmd_ton_abi(args: argparse.Namespace) -> None:
    import sys

    from audit_core.ton.abi import load_abi

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    abi = load_abi(program, args.path)
    if abi is not None:
        payload = abi.to_dict()
    else:
        payload = {
            "name": "", "receivers": [], "getters": [],
            "note": "no Tact .abi found. Compile the contract with the Tact compiler first",
        }

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / TON_DIR / "abi.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_ton_run(args: argparse.Namespace) -> None:
    """One-command pipeline: init -> fingerprint -> threat-model -> detect ->
    build -> cargo-audit -> misti -> exploit-gen -> dynamic -> bridge.

    Each step is isolated in its own try/except so a failure is logged and the
    pipeline continues. All artefacts land under ``<output_dir>/ton/``. The
    tool-invoking steps (build, cargo-audit) skip external tools by default for a
    fast one-command run and degrade gracefully when a binary is absent.
    """
    import sys

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    pack_out = (output_dir / TON_DIR).resolve()
    skip_tools = bool(getattr(args, "skip_tools", True))

    written: list[str] = []
    errors: list[str] = []

    def _step(name: str) -> None:
        print(f"[ton-run] {name}", file=sys.stderr)

    def _write(name: str, payload: object) -> None:
        out_path = pack_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    try:
        _step("init")
        from audit_core.ton.artefacts import init_ton_output

        init_ton_output(output_dir)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"init: {exc}")
        print(f"[ton-run] init failed: {exc}", file=sys.stderr)

    try:
        _step("fingerprint")
        from audit_core.ton.fingerprint import run_fingerprint

        _write("fingerprint.json", run_fingerprint(program))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"fingerprint: {exc}")
        print(f"[ton-run] fingerprint failed: {exc}", file=sys.stderr)

    try:
        _step("threat-model")
        from audit_core.ton.threat_model import run_threat_model

        _write("threat-model.json", run_threat_model(program))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"threat-model: {exc}")
        print(f"[ton-run] threat-model failed: {exc}", file=sys.stderr)

    findings_payload: dict = {}
    try:
        _step("detect")
        from audit_core.ton.checks import run_findings
        from audit_core.ton.detectors import DetectorContext
        from audit_core.ton.source import load_program

        sources = load_program(program)
        ctx = DetectorContext.from_sources(
            program, [(sf.path, sf.text) for sf in sources]
        )
        findings_payload = run_findings(ctx)
        _write("findings.json", findings_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"detect: {exc}")
        print(f"[ton-run] detect failed: {exc}", file=sys.stderr)

    try:
        _step("build")
        from audit_core.ton.integrations.build import run_build

        _write("build.json", run_build(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"build: {exc}")
        print(f"[ton-run] build failed: {exc}", file=sys.stderr)

    try:
        _step("cargo-audit")
        from audit_core.ton.integrations.cargo_audit import run_cargo_audit

        _write("cargo-audit.json", run_cargo_audit(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"cargo-audit: {exc}")
        print(f"[ton-run] cargo-audit failed: {exc}", file=sys.stderr)

    try:
        _step("misti")
        from audit_core.ton.integrations.misti import run_misti

        _write("misti.json", run_misti(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"misti: {exc}")
        print(f"[ton-run] misti failed: {exc}", file=sys.stderr)

    try:
        _step("exploit-gen")
        from audit_core.ton.exploit import run_exploit_gen

        _write("exploit-prep.json", run_exploit_gen(program, output_dir=output_dir))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"exploit-gen: {exc}")
        print(f"[ton-run] exploit-gen failed: {exc}", file=sys.stderr)

    try:
        _step("dynamic")
        from audit_core.ton.dynamic.sandbox import run_dynamic

        _write("dynamic.json", run_dynamic(program, output_dir=output_dir, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"dynamic: {exc}")
        print(f"[ton-run] dynamic failed: {exc}", file=sys.stderr)

    try:
        _step("bridge")
        from audit_core.pack_bridge import bridge_findings

        _write("validated-findings.json", bridge_findings(findings_payload, pack=TON_DIR))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"bridge: {exc}")
        print(f"[ton-run] bridge failed: {exc}", file=sys.stderr)

    counts = findings_payload.get("counts", {}) if isinstance(findings_payload, dict) else {}
    summary = {
        "pack": TON_DIR,
        "program": str(program),
        "outputDir": str(pack_out),
        "artefacts": sorted(set(written)),
        "findingCounts": counts,
        "errors": errors,
    }
    _write("run-summary.json", summary)
    print(json.dumps(summary, indent=2))


def _cmd_ton_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.ton.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:26} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the TON pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "ton-init",
        help="Scaffold the ton pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_ton_init)

    p_fp = sub.add_parser(
        "ton-fingerprint",
        help="Fingerprint a TON program (FunC/Tact, entry points, get-methods, "
             "message opcodes) into fingerprint.json",
    )
    p_fp.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.set_defaults(func=_cmd_ton_fingerprint)

    p_doc = sub.add_parser(
        "ton-doctor", help="Report which ton pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_ton_doctor)

    p_build = sub.add_parser(
        "ton-build",
        help="Build the FunC/Tact contract (func/fift/tact) into build.json",
    )
    p_build.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_build.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_build.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke the compiler; only report existing artefacts",
    )
    p_build.set_defaults(func=_cmd_ton_build)

    p_det = sub.add_parser(
        "ton-detect",
        help="Run the ton static detectors over a program into findings.json",
    )
    p_det.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_ton_detect)

    p_misti = sub.add_parser(
        "ton-misti",
        help="Run Misti source-level static analysis (Tact) into misti.json",
    )
    p_misti.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_misti.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_misti.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke misti; emit a skipped placeholder",
    )
    p_misti.set_defaults(func=_cmd_ton_misti)

    p_tm = sub.add_parser(
        "ton-threat-model",
        help="Build the ton p2 threat model over a program into threat-model.json",
    )
    p_tm.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_ton_threat_model)

    p_exp = sub.add_parser(
        "ton-exploit-gen",
        help=(
            "Generate p6 exploit-PoC scaffolds from findings.json into "
            "ton/exploit-prep.json (+ TON test stubs under ton/exploits/)"
        ),
    )
    p_exp.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_ton_exploit_gen)

    p_dyn = sub.add_parser(
        "ton-dynamic",
        help=(
            "Generate @ton/sandbox invariant harnesses (p5) from the p2 threat "
            "model and run `blueprint test` into ton/dynamic.json (+ harnesses "
            "under ton/dynamic/)"
        ),
    )
    p_dyn.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_dyn.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_dyn.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke `blueprint test`; only emit the harness scaffolds",
    )
    p_dyn.set_defaults(func=_cmd_ton_dynamic)

    p_sg = sub.add_parser(
        "ton-sandbox-gen",
        help=(
            "Generate @ton/sandbox invariant test scaffolds (.spec.ts) from the "
            "p2 threat model + fingerprint, without invoking `blueprint test` "
            "(the standalone generator half of ton-dynamic)"
        ),
    )
    p_sg.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_sg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory to write the .spec.ts scaffolds to (default: <program>/tests)",
    )
    p_sg.set_defaults(func=_cmd_ton_sandbox_gen)

    p_abi = sub.add_parser(
        "ton-abi",
        help="Parse the Tact ABI (receivers + getters + message types) into abi.json",
    )
    p_abi.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_abi.add_argument(
        "--path", type=Path, default=None,
        help="Path to the .abi file (default: auto-discover)",
    )
    p_abi.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_abi.set_defaults(func=_cmd_ton_abi)

    p_run = sub.add_parser(
        "ton-run",
        help=(
            "One-command pipeline: init -> fingerprint -> threat-model -> "
            "detect -> build -> cargo-audit -> misti -> exploit-gen -> "
            "dynamic -> bridge, writing all artefacts under ton/"
        ),
    )
    p_run.add_argument("program", type=Path, help="Path to the TON program or workspace")
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", dest="skip_tools", action="store_true", default=True,
        help="Skip invoking the TON toolchain (default: skipped for a fast run)",
    )
    p_run.set_defaults(func=_cmd_ton_run)

    p_tax = sub.add_parser(
        "ton-taxonomy", help="List the ton vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_ton_taxonomy)
