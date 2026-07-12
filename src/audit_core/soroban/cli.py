"""Soroban pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main CLI
calls once. All Soroban subcommands are added here so the EVM ``cli.py`` need
only reference the pack by name, keeping the seam intact: none of the EVM phase
handlers are touched, and removing this one call removes the whole pack.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_soroban_init(args: argparse.Namespace) -> None:
    from audit_core.soroban.artefacts import init_soroban_output

    out = init_soroban_output(args.output, force=args.force)
    print(out)


def _cmd_soroban_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    fp = run_fingerprint(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_soroban_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.checks import run_findings
    from audit_core.soroban.detectors import DetectorContext
    from audit_core.soroban.source import load_contract

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_contract(program)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources]
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_soroban_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.integrations.build import run_build

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_build(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "build.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_soroban_cargo_audit(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.integrations.cargo_audit import run_cargo_audit

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_cargo_audit(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "cargo-audit.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_soroban_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    tm = run_threat_model(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(tm, indent=2))
    print(json.dumps(tm, indent=2))


def _cmd_soroban_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)

    out_path = (output_dir / SOROBAN_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_soroban_kani(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.kani import run_kani
    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    tm_path = (output_dir / SOROBAN_DIR / "threat-model.json").resolve()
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
        pack=SOROBAN_DIR,
    )
    print(json.dumps(payload, indent=2))


def _cmd_soroban_scout(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.integrations.scout import run_scout_audit

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_scout_audit(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "scout.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_soroban_spec(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.spec import load_spec

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    spec = load_spec(program, args.wasm)
    if spec is not None:
        payload = spec.to_dict()
    else:
        payload = {
            "functions": [],
            "udts": [],
            "note": "no contractspecv0 section found — build the contract "
                    "(cargo build --target wasm32-unknown-unknown --release) first",
        }

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "spec.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_soroban_dynamic(args: argparse.Namespace) -> None:
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR
    from audit_core.soroban.dynamic.run import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_dynamic(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOROBAN_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_soroban_fuzz_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.fuzz_gen_common import write_fuzz_targets
    from audit_core.soroban.fingerprint import run_fingerprint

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


def _cmd_soroban_run(args: argparse.Namespace) -> None:
    """Run the whole Soroban pack pipeline with one command.

    Executes the pack phases in order (init → fingerprint → threat-model →
    detect → exploit-gen → kani prover → findings bridge). Each step is isolated
    in a try/except so a failure is logged to stderr and the pipeline continues;
    a partial run still writes whatever artefacts succeeded. All outputs land
    under ``<output-dir>/soroban/``.
    """
    import sys

    from audit_core.soroban.artefacts import SOROBAN_DIR, init_soroban_output

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    soroban_out = (output_dir / SOROBAN_DIR).resolve()

    artefacts: list[str] = []
    counts: dict[str, int] = {}
    errors: list[str] = []

    def _step(name: str, fn: Callable[[], None]) -> None:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - each step must not abort the run
            msg = f"{name}: {type(exc).__name__}: {exc}"
            errors.append(msg)
            print(f"[soroban-run] step failed: {msg}", file=sys.stderr)

    def _write(name: str, payload: object) -> None:
        out_path = (soroban_out / name).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        artefacts.append(name)

    # 1. init — scaffold the output tree with blank templates.
    def _init() -> None:
        init_soroban_output(output_dir, force=args.force)

    _step("init", _init)

    # 2. fingerprint.
    def _fingerprint() -> None:
        from audit_core.soroban.fingerprint import run_fingerprint

        _write("fingerprint.json", run_fingerprint(program))

    _step("fingerprint", _fingerprint)

    # 3. threat-model.
    def _threat_model() -> None:
        from audit_core.soroban.threat_model import run_threat_model

        _write("threat-model.json", run_threat_model(program))

    _step("threat-model", _threat_model)

    # 4. detect (findings).
    def _detect() -> None:
        from audit_core.soroban.checks import run_findings
        from audit_core.soroban.detectors import DetectorContext
        from audit_core.soroban.source import load_contract

        sources = load_contract(program)
        ctx = DetectorContext.from_sources(
            program, [(sf.path, sf.text) for sf in sources]
        )
        payload = run_findings(ctx)
        counts.update(payload.get("counts", {}))
        _write("findings.json", payload)

    _step("detect", _detect)

    # 4b. build — report the contract Wasm (tool invocation skipped by default).
    def _build() -> None:
        from audit_core.soroban.integrations.build import run_build

        _write("build.json", run_build(program, skip_tools=args.skip_tools))

    _step("build", _build)

    # 4c. cargo-audit — RustSec advisories over the crate dependencies.
    def _cargo_audit() -> None:
        from audit_core.soroban.integrations.cargo_audit import run_cargo_audit

        _write("cargo-audit.json", run_cargo_audit(program, skip_tools=args.skip_tools))

    _step("cargo-audit", _cargo_audit)

    # 5. exploit-gen.
    def _exploit_gen() -> None:
        from audit_core.soroban.exploit import run_exploit_gen

        payload = run_exploit_gen(program, output_dir=output_dir)
        _write("exploit-prep.json", payload)

    _step("exploit-gen", _exploit_gen)

    # 6. Kani prover — defaults to harness-only (skip external cargo kani).
    def _kani() -> None:
        from audit_core.rust_wasm.kani import run_kani
        from audit_core.soroban.threat_model import run_threat_model

        tm_path = (soroban_out / "threat-model.json").resolve()
        invariants: list[dict] = []
        if tm_path.is_file():
            try:
                invariants = json.loads(tm_path.read_text()).get("invariants", [])
            except (json.JSONDecodeError, ValueError):
                invariants = []
        if not invariants:
            invariants = run_threat_model(program).get("invariants", [])
        run_kani(
            program,
            invariants=invariants,
            output_dir=output_dir,
            skip_tools=args.skip_tools,
            pack=SOROBAN_DIR,
        )
        artefacts.append("kani.json")

    _step("kani", _kani)

    # 7. bridge findings into the engine's validated-findings shape (optional).
    def _bridge() -> None:
        from audit_core.pack_bridge import bridge_findings

        findings_path = (soroban_out / "findings.json").resolve()
        if not findings_path.is_file():
            return
        findings_json = json.loads(findings_path.read_text())
        _write("validated-findings.json", bridge_findings(findings_json, pack=SOROBAN_DIR))

    _step("bridge", _bridge)

    # ── summary ────────────────────────────────────────────────────────────
    available: list[str] = []

    def _tools() -> None:
        from audit_core.soroban.toolspec import doctor

        available.extend(t["name"] for t in doctor() if t.get("available"))

    _step("doctor", _tools)

    summary = {
        "program": str(program),
        "outputDir": str(soroban_out),
        "artefacts": sorted(set(artefacts)),
        "counts": counts,
        "toolsAvailable": available,
        "errors": errors,
    }
    print(json.dumps(summary, indent=2))


def _cmd_soroban_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.soroban.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:24} {c.default_severity:6} {c.title}")


def _cmd_soroban_doctor(args: argparse.Namespace) -> None:
    from audit_core.soroban.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:20} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Soroban pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "soroban-init",
        help="Scaffold the Soroban pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_soroban_init)

    p_fp = sub.add_parser(
        "soroban-fingerprint",
        help="Fingerprint a Soroban contract (source scan) into fingerprint.json",
    )
    p_fp.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.add_argument(
        "--skip-tools", action="store_true",
        help="Source-only fingerprint; do not invoke external toolchains",
    )
    p_fp.set_defaults(func=_cmd_soroban_fingerprint)

    p_det = sub.add_parser(
        "soroban-detect",
        help="Run the Soroban static detectors over a contract into findings.json",
    )
    p_det.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_soroban_detect)

    p_build = sub.add_parser(
        "soroban-build",
        help="Build the Soroban contract Wasm (stellar contract build / cargo) "
             "into build.json",
    )
    p_build.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_build.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_build.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke the build toolchain; only report existing artefacts",
    )
    p_build.set_defaults(func=_cmd_soroban_build)

    p_ca = sub.add_parser(
        "soroban-cargo-audit",
        help="Scan the contract crate dependencies against the RustSec advisory "
             "DB into cargo-audit.json",
    )
    p_ca.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_ca.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_ca.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke cargo-audit",
    )
    p_ca.set_defaults(func=_cmd_soroban_cargo_audit)

    p_scout = sub.add_parser(
        "soroban-scout",
        help="Run CoinFabrik Scout static analysis (cargo scout-audit) into scout.json",
    )
    p_scout.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_scout.add_argument("--skip-tools", action="store_true", help="Do not invoke scout")
    p_scout.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_scout.set_defaults(func=_cmd_soroban_scout)

    p_spec = sub.add_parser(
        "soroban-spec",
        help="Parse the Soroban contract spec (wasm contractspecv0 section: "
             "exported functions + user-defined types) into spec.json",
    )
    p_spec.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_spec.add_argument(
        "--wasm", type=Path, default=None,
        help="Path to the built .wasm (default: auto-discover under target/)",
    )
    p_spec.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_spec.set_defaults(func=_cmd_soroban_spec)

    p_tm = sub.add_parser(
        "soroban-threat-model",
        help="Build the p2 threat model (actors, trust boundaries, invariants) into threat-model.json",
    )
    p_tm.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_soroban_threat_model)

    p_exp = sub.add_parser(
        "soroban-exploit-gen",
        help="Generate Soroban testutils exploit PoC stubs from findings into exploit-prep.json",
    )
    p_exp.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_soroban_exploit_gen)

    p_kani = sub.add_parser(
        "soroban-kani",
        help="Generate Kani (p5) proof harnesses from the p2 invariants and run "
             "cargo kani into soroban/kani.json (+ harnesses under soroban/kani/)",
    )
    p_kani.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_kani.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo kani")
    p_kani.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_kani.set_defaults(func=_cmd_soroban_kani)

    p_dyn = sub.add_parser(
        "soroban-dynamic",
        help="Run cargo test and ingest panics / assertion / test failures into dynamic.json",
    )
    p_dyn.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_dyn.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo test")
    p_dyn.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_dyn.set_defaults(func=_cmd_soroban_dynamic)

    p_fg = sub.add_parser(
        "soroban-fuzz-gen",
        help=(
            "Generate cargo-fuzz (libFuzzer) target scaffolds from the exported "
            "functions (one per fn under fuzz/fuzz_targets/)"
        ),
    )
    p_fg.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_fg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory to write fuzz targets to (default: <program>/fuzz/fuzz_targets)",
    )
    p_fg.set_defaults(func=_cmd_soroban_fuzz_gen)

    p_run = sub.add_parser(
        "soroban-run",
        help="Run the whole Soroban pack pipeline (init → fingerprint → "
             "threat-model → detect → exploit-gen → kani → bridge) with one command",
    )
    p_run.add_argument("program", type=Path, help="Path to the Soroban contract / workspace")
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", action=argparse.BooleanOptionalAction, default=True,
        help="Skip external tool invocation (cargo kani) in the prover step "
             "(default: skip; pass --no-skip-tools to invoke tools)",
    )
    p_run.add_argument("--force", action="store_true", help="Overwrite existing artefacts")
    p_run.set_defaults(func=_cmd_soroban_run)

    p_tax = sub.add_parser(
        "soroban-taxonomy",
        help="List the Soroban vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_soroban_taxonomy)

    p_doc = sub.add_parser(
        "soroban-doctor",
        help="Report which Soroban pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_soroban_doctor)
