"""Stylus pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main CLI
calls once. All Stylus subcommands are added here so the main ``cli.py`` need
only reference the pack by name, keeping the seam intact.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
STYLUS_DIR = "stylus"


def _cmd_stylus_init(args: argparse.Namespace) -> None:
    from audit_core.stylus.artefacts import init_stylus_output

    out = init_stylus_output(args.output, force=args.force)
    print(out)


def _cmd_stylus_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    fp = run_fingerprint(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_stylus_doctor(args: argparse.Namespace) -> None:
    import audit_core.stylus.integrations.build  # noqa: F401  (registers ToolSpecs)
    import audit_core.stylus.integrations.cargo_audit  # noqa: F401
    from audit_core.stylus.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_stylus_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.integrations.build import run_build

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_build(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "build.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_stylus_cargo_audit(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.integrations.cargo_audit import run_cargo_audit

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_cargo_audit(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "cargo-audit.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_stylus_clippy(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.integrations.clippy import run_clippy_audit

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_clippy_audit(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "clippy.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_stylus_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.checks import run_findings
    from audit_core.stylus.detectors import DetectorContext
    from audit_core.stylus.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_program(program)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources]
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_stylus_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    payload = run_threat_model(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_stylus_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)

    out_path = (output_dir / STYLUS_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_stylus_kani(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.kani import run_kani
    from audit_core.stylus.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    tm_path = (output_dir / STYLUS_DIR / "threat-model.json").resolve()
    invariants: list[dict] = []
    if tm_path.is_file():
        try:
            invariants = json.loads(tm_path.read_text()).get("invariants", [])
        except (json.JSONDecodeError, ValueError):
            invariants = []
    if not invariants:
        invariants = run_threat_model(program).get("invariants", [])

    payload = run_kani(
        program,
        invariants=invariants,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        pack=STYLUS_DIR,
    )
    print(json.dumps(payload, indent=2))


def _cmd_stylus_dynamic(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.dynamic.run import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_dynamic(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_stylus_fuzz_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.fuzz_gen_common import write_fuzz_targets
    from audit_core.stylus.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    fns = [
        f["name"]
        for f in run_fingerprint(program).get("functions", [])
        if isinstance(f, dict) and f.get("name")
    ]
    out_dir = (args.output_dir or (program / "fuzz" / "fuzz_targets")).resolve()
    for p in write_fuzz_targets(fns, out_dir, contract=program.name or "contract"):
        print(p)


def _cmd_stylus_abi(args: argparse.Namespace) -> None:
    import sys

    from audit_core.stylus.abi import load_abi

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    abi = load_abi(program, args.path)
    if abi is not None:
        payload = abi.to_dict()
    else:
        payload = {
            "functions": [], "events": [], "errors": [],
            "note": "no Ethereum ABI JSON found — run "
                    "`cargo stylus export-abi --json > abi.json` first",
        }

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / STYLUS_DIR / "abi.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_stylus_run(args: argparse.Namespace) -> None:
    """One-command pipeline: init -> fingerprint -> threat-model -> detect ->
    build -> cargo-audit -> exploit-gen -> kani -> bridge.

    Each step is isolated in its own try/except so a failure is logged and the
    pipeline continues. All artefacts land under ``<output_dir>/stylus/``.
    Tool-invoking steps (build, cargo-audit, kani) skip external tools by default
    for a fast one-command run and degrade gracefully when a binary is absent.
    """
    import sys

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    pack_out = (output_dir / STYLUS_DIR).resolve()
    skip_tools = bool(getattr(args, "skip_tools", True))

    written: list[str] = []
    errors: list[str] = []

    def _step(name: str) -> None:
        print(f"[stylus-run] {name}", file=sys.stderr)

    def _write(name: str, payload: object) -> None:
        out_path = pack_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    # 1. init — scaffold blank artefact templates into the output tree.
    try:
        _step("init")
        from audit_core.stylus.artefacts import init_stylus_output

        init_stylus_output(output_dir)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"init: {exc}")
        print(f"[stylus-run] init failed: {exc}", file=sys.stderr)

    # 1b. fingerprint — SDK detection + exported methods + crates.
    try:
        _step("fingerprint")
        from audit_core.stylus.fingerprint import run_fingerprint

        _write("fingerprint.json", run_fingerprint(program))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"fingerprint: {exc}")
        print(f"[stylus-run] fingerprint failed: {exc}", file=sys.stderr)

    # 2. threat-model (p2)
    invariants: list[dict] = []
    try:
        _step("threat-model")
        from audit_core.stylus.threat_model import run_threat_model

        tm_payload = run_threat_model(program)
        invariants = tm_payload.get("invariants", [])
        _write("threat-model.json", tm_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"threat-model: {exc}")
        print(f"[stylus-run] threat-model failed: {exc}", file=sys.stderr)

    # 3. detect (findings source scan)
    findings_payload: dict = {}
    try:
        _step("detect")
        from audit_core.stylus.checks import run_findings
        from audit_core.stylus.detectors import DetectorContext
        from audit_core.stylus.source import load_program

        sources = load_program(program)
        ctx = DetectorContext.from_sources(
            program, [(sf.path, sf.text) for sf in sources]
        )
        findings_payload = run_findings(ctx)
        _write("findings.json", findings_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"detect: {exc}")
        print(f"[stylus-run] detect failed: {exc}", file=sys.stderr)

    # 3b. build — report the contract Wasm (tool invocation skipped by default).
    try:
        _step("build")
        from audit_core.stylus.integrations.build import run_build

        _write("build.json", run_build(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"build: {exc}")
        print(f"[stylus-run] build failed: {exc}", file=sys.stderr)

    # 3c. cargo-audit — RustSec advisories over the crate dependencies.
    try:
        _step("cargo-audit")
        from audit_core.stylus.integrations.cargo_audit import run_cargo_audit

        _write("cargo-audit.json", run_cargo_audit(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"cargo-audit: {exc}")
        print(f"[stylus-run] cargo-audit failed: {exc}", file=sys.stderr)

    # 4. exploit-gen (p6)
    try:
        _step("exploit-gen")
        from audit_core.stylus.exploit import run_exploit_gen

        exp_payload = run_exploit_gen(program, output_dir=output_dir)
        _write("exploit-prep.json", exp_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"exploit-gen: {exc}")
        print(f"[stylus-run] exploit-gen failed: {exc}", file=sys.stderr)

    # 5. kani prover (p5) — skipped by default for a fast one-command run.
    tools_available = False
    try:
        _step("stylus-kani")
        from audit_core.rust_wasm.kani import run_kani

        kani_payload = run_kani(
            program,
            invariants=invariants,
            output_dir=output_dir,
            skip_tools=skip_tools,
            pack=STYLUS_DIR,
        )
        tools_available = bool(kani_payload.get("available", False))
        if (pack_out / "kani.json").is_file():
            written.append("kani.json")
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"stylus-kani: {exc}")
        print(f"[stylus-run] stylus-kani failed: {exc}", file=sys.stderr)

    # 6. bridge findings into the engine's validated-findings shape (p7 seam).
    try:
        _step("bridge")
        from audit_core.pack_bridge import bridge_findings

        bridged = bridge_findings(findings_payload, pack=STYLUS_DIR)
        _write("validated-findings.json", bridged)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"bridge: {exc}")
        print(f"[stylus-run] bridge failed: {exc}", file=sys.stderr)

    counts = findings_payload.get("counts", {}) if isinstance(findings_payload, dict) else {}
    summary = {
        "pack": STYLUS_DIR,
        "program": str(program),
        "outputDir": str(pack_out),
        "artefacts": sorted(set(written)),
        "findingCounts": counts,
        "toolsAvailable": {"kani": tools_available},
        "errors": errors,
    }
    _write("run-summary.json", summary)
    print(json.dumps(summary, indent=2))


def _cmd_stylus_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.stylus.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:26} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Stylus pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "stylus-init",
        help="Scaffold the stylus pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_stylus_init)

    p_fp = sub.add_parser(
        "stylus-fingerprint",
        help="Fingerprint a Stylus contract (SDK detection, exported methods, "
             "crates) into fingerprint.json",
    )
    p_fp.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.set_defaults(func=_cmd_stylus_fingerprint)

    p_doc = sub.add_parser(
        "stylus-doctor",
        help="Report which stylus pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_stylus_doctor)

    p_build = sub.add_parser(
        "stylus-build",
        help="Build the contract Wasm (cargo build --target wasm32-unknown-unknown) "
             "into build.json",
    )
    p_build.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_build.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_build.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke cargo; only report existing artefacts",
    )
    p_build.set_defaults(func=_cmd_stylus_build)

    p_ca = sub.add_parser(
        "stylus-cargo-audit",
        help="Scan the contract crate dependencies against the RustSec advisory "
             "DB into cargo-audit.json",
    )
    p_ca.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_ca.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_ca.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke cargo-audit"
    )
    p_ca.set_defaults(func=_cmd_stylus_cargo_audit)

    p_clip = sub.add_parser(
        "stylus-clippy",
        help="Run cargo clippy semantic-lint static analysis into clippy.json",
    )
    p_clip.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_clip.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo clippy")
    p_clip.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_clip.set_defaults(func=_cmd_stylus_clippy)

    p_det = sub.add_parser(
        "stylus-detect",
        help="Run the stylus static detectors over a program into findings.json",
    )
    p_det.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_stylus_detect)

    p_tm = sub.add_parser(
        "stylus-threat-model",
        help=(
            "Build the stylus p2 threat model over a program into "
            "threat-model.json"
        ),
    )
    p_tm.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_stylus_threat_model)

    p_exp = sub.add_parser(
        "stylus-exploit-gen",
        help=(
            "Generate p6 exploit-PoC scaffolds from findings.json into "
            "stylus/exploit-prep.json (+ Rust test stubs under "
            "stylus/exploits/)"
        ),
    )
    p_exp.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_stylus_exploit_gen)

    p_kani = sub.add_parser(
        "stylus-kani",
        help=(
            "Generate Kani (p5) proof harnesses from the p2 invariants and run "
            "cargo kani into stylus/kani.json (+ harnesses under stylus/kani/)"
        ),
    )
    p_kani.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_kani.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke cargo kani"
    )
    p_kani.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_kani.set_defaults(func=_cmd_stylus_kani)

    p_dyn = sub.add_parser(
        "stylus-dynamic",
        help="Run cargo test and ingest panics / assertion / test failures into dynamic.json",
    )
    p_dyn.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_dyn.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo test")
    p_dyn.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_dyn.set_defaults(func=_cmd_stylus_dynamic)

    p_fg = sub.add_parser(
        "stylus-fuzz-gen",
        help=(
            "Generate cargo-fuzz (libFuzzer) target scaffolds from the exported "
            "functions (one per fn under fuzz/fuzz_targets/)"
        ),
    )
    p_fg.add_argument("program", type=Path, help="Path to the Stylus contract or workspace")
    p_fg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory to write fuzz targets to (default: <program>/fuzz/fuzz_targets)",
    )
    p_fg.set_defaults(func=_cmd_stylus_fuzz_gen)

    p_abi = sub.add_parser(
        "stylus-abi",
        help="Parse the exported Ethereum ABI (cargo stylus export-abi --json) into abi.json",
    )
    p_abi.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_abi.add_argument(
        "--path", type=Path, default=None,
        help="Path to the ABI JSON (default: auto-discover)",
    )
    p_abi.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_abi.set_defaults(func=_cmd_stylus_abi)

    p_run = sub.add_parser(
        "stylus-run",
        help=(
            "One-command pipeline: init -> threat-model -> detect -> exploit-gen -> "
            "kani -> bridge, writing all artefacts under stylus/"
        ),
    )
    p_run.add_argument(
        "program", type=Path, help="Path to the Stylus contract or workspace"
    )
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", dest="skip_tools", action="store_true", default=True,
        help="Skip invoking cargo kani (default: skipped for a fast run)",
    )
    p_run.set_defaults(func=_cmd_stylus_run)

    p_tax = sub.add_parser(
        "stylus-taxonomy",
        help="List the stylus vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_stylus_taxonomy)
