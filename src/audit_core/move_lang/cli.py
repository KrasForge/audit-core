"""Move pack command registration.

A single ``register(subparsers)`` entry point the main CLI calls once, keeping
the seam intact: no EVM phase handler is touched, and removing the one call
removes the whole pack.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Callable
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


def _cmd_move_doctor(args: argparse.Namespace) -> None:
    import audit_core.move_lang.integrations  # noqa: F401  (registers ToolSpecs)
    from audit_core.move_lang.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_move_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.integrations.build import run_build

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")
    result = run_build(package, chain=args.chain, test=args.test, skip_tools=args.skip_tools)
    print(json.dumps(result, indent=2))


def _cmd_move_analyzer(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.integrations.move_analyzer import run_move_analyzer

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")
    result = run_move_analyzer(package, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / MOVE_DIR / "move-analyzer.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_move_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.checks import run_findings
    from audit_core.move_lang.detectors import DetectorContext
    from audit_core.move_lang.source import detect_chain, load_package

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")

    sources = load_package(package)
    chain = args.chain or detect_chain(sources)
    ctx = DetectorContext.from_sources(
        package, [(sf.path, sf.text) for sf in sources], chain
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / MOVE_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_move_prove(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.dynamic.prover import generate_specs, run_prover

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    move_out = (output_dir / MOVE_DIR).resolve()
    move_out.mkdir(parents=True, exist_ok=True)

    if args.gen_specs:
        specs = generate_specs(package)
        (move_out / "specs.spec.move").write_text(specs)
        print(move_out / "specs.spec.move")
        return

    result = run_prover(package, skip_tools=args.skip_tools)
    (move_out / "prover.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_move_fuzz(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.dynamic.fuzz import run_fuzz

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")
    result = run_fuzz(package, chain=args.chain, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / MOVE_DIR / "fuzz.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_move_fuzz_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.dynamic.harness import write_harness
    from audit_core.move_lang.fingerprint import run_fingerprint

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")

    fp = run_fingerprint(package)
    entries = [
        f["name"]
        for f in fp.get("functions", [])
        if isinstance(f, dict) and f.get("entry") and f.get("name")
    ]
    module = package.name or "target"

    out_dir = (args.output_dir or (package / "tests")).resolve()
    for p in write_harness(entries, out_dir, module_name=module):
        print(p)


def _cmd_move_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.threat_model import run_threat_model

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")
    result = run_threat_model(package, chain=args.chain)

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / MOVE_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_move_prover(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.prover import run_prover
    from audit_core.move_lang.threat_model import run_threat_model

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    move_out = (output_dir / MOVE_DIR).resolve()
    move_out.mkdir(parents=True, exist_ok=True)

    # Prefer the pack's already-built threat-model invariants; regenerate if absent.
    invariants = None
    tm_path = move_out / "threat-model.json"
    if tm_path.is_file():
        try:
            loaded = json.loads(tm_path.read_text()).get("invariants")
            if isinstance(loaded, list):
                invariants = loaded
        except (OSError, ValueError):
            invariants = None
    if invariants is None:
        invariants = run_threat_model(package, chain=args.chain).get("invariants", [])

    result = run_prover(
        package, invariants=invariants, output_dir=move_out,
        skip_tools=args.skip_tools,
    )
    print(json.dumps(result, indent=2))


def _cmd_move_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR
    from audit_core.move_lang.exploit import run_exploit_gen

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")

    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    move_out = (output_dir / MOVE_DIR).resolve()
    move_out.mkdir(parents=True, exist_ok=True)

    findings = None
    if args.findings is not None:
        findings = json.loads(args.findings.read_text())

    result = run_exploit_gen(
        package, findings=findings, output_dir=move_out, chain=args.chain
    )
    out_path = move_out / "exploit-prep.json"
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_move_run(args: argparse.Namespace) -> None:
    """One-command pipeline: init → fingerprint → threat-model → detect →
    exploit-gen → move-prover (p5) → optional findings bridge.

    Every step is isolated in try/except so a single tool/step failure logs and
    the pipeline continues; a run summary is printed at the end.
    """
    import sys

    from audit_core.move_lang.artefacts import MOVE_DIR, init_move_output
    from audit_core.move_lang.exploit import run_exploit_gen
    from audit_core.move_lang.fingerprint import run_fingerprint
    from audit_core.move_lang.prover import run_prover
    from audit_core.move_lang.threat_model import run_threat_model

    package = args.package.resolve()
    if not package.is_dir():
        sys.exit(f"error: {package} is not a directory")

    chain = args.chain
    skip_tools = args.skip_tools
    output_dir = args.output_dir or (package / _DEFAULT_OUTPUT_DIR)
    move_out = (output_dir / MOVE_DIR).resolve()

    completed: list[str] = []
    failed: list[str] = []

    def _step(name: str, fn: Callable[[], None]) -> None:
        try:
            fn()
            completed.append(name)
        except Exception as exc:  # noqa: BLE001 - one failing step must not abort the run
            failed.append(name)
            print(f"[move-run] step '{name}' failed: {exc}", file=sys.stderr)

    def _init() -> None:
        init_move_output(output_dir, force=True)

    def _fingerprint() -> None:
        fp = run_fingerprint(package)
        (move_out / "fingerprint.json").write_text(json.dumps(fp, indent=2))

    def _threat_model() -> None:
        tm = run_threat_model(package, chain=chain)
        (move_out / "threat-model.json").write_text(json.dumps(tm, indent=2))

    def _detect() -> None:
        from audit_core.move_lang.checks import run_findings
        from audit_core.move_lang.detectors import DetectorContext
        from audit_core.move_lang.source import detect_chain, load_package

        sources = load_package(package)
        resolved = chain or detect_chain(sources)
        ctx = DetectorContext.from_sources(
            package, [(sf.path, sf.text) for sf in sources], resolved
        )
        payload = run_findings(ctx)
        (move_out / "findings.json").write_text(json.dumps(payload, indent=2))

    def _exploit_gen() -> None:
        result = run_exploit_gen(
            package, findings=None, output_dir=move_out, chain=chain
        )
        (move_out / "exploit-prep.json").write_text(json.dumps(result, indent=2))

    def _prover() -> None:
        invariants = None
        tm_path = move_out / "threat-model.json"
        if tm_path.is_file():
            try:
                loaded = json.loads(tm_path.read_text()).get("invariants")
                if isinstance(loaded, list):
                    invariants = loaded
            except (OSError, ValueError):
                invariants = None
        if invariants is None:
            invariants = run_threat_model(package, chain=chain).get("invariants", [])
        result = run_prover(
            package, invariants=invariants, output_dir=move_out,
            skip_tools=skip_tools,
        )
        (move_out / "move-prover.json").write_text(json.dumps(result, indent=2))

    def _bridge() -> None:
        from audit_core.pack_bridge import bridge_findings

        findings_path = move_out / "findings.json"
        if not findings_path.is_file():
            return
        payload = json.loads(findings_path.read_text())
        bridged = bridge_findings(payload, pack="move")
        (move_out / "validated-findings.json").write_text(json.dumps(bridged, indent=2))

    move_out.mkdir(parents=True, exist_ok=True)
    _step("init", _init)
    _step("fingerprint", _fingerprint)
    _step("threat-model", _threat_model)
    _step("detect", _detect)
    _step("exploit-gen", _exploit_gen)
    _step("move-prover", _prover)
    if args.bridge:
        _step("bridge", _bridge)

    # ── summary ────────────────────────────────────────────────────────────
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    findings_path = move_out / "findings.json"
    if findings_path.is_file():
        try:
            fc = json.loads(findings_path.read_text()).get("counts")
            if isinstance(fc, dict):
                counts = {k: int(fc.get(k, 0)) for k in counts}
        except (OSError, ValueError):
            pass

    tools_available: list[str] = []
    try:
        import audit_core.move_lang.integrations  # noqa: F401  (registers ToolSpecs)
        from audit_core.move_lang.toolspec import doctor

        tools_available = [t["name"] for t in doctor() if t.get("available")]
    except Exception as exc:  # noqa: BLE001 - summary must never crash the run
        print(f"[move-run] tool probe failed: {exc}", file=sys.stderr)

    artefacts_written = sorted(
        p.name for p in move_out.glob("*.json") if p.is_file()
    )

    summary = {
        "package": str(package),
        "outputDir": str(move_out),
        "stepsCompleted": completed,
        "stepsFailed": failed,
        "artefacts": artefacts_written,
        "findingCounts": counts,
        "toolsAvailable": tools_available,
    }
    (move_out / "run-summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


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

    p_doc = sub.add_parser(
        "move-doctor",
        help="Report which Move pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_move_doctor)

    p_build = sub.add_parser(
        "move-build",
        help="Build/test a Move package (aptos move / sui move)",
    )
    p_build.add_argument("package", type=Path, help="Path to the Move package")
    p_build.add_argument("--chain", default="aptos", help="Target chain (aptos/sui)")
    p_build.add_argument("--test", action="store_true", help="Run tests instead of compile")
    p_build.add_argument("--skip-tools", action="store_true", help="Do not invoke the tool")
    p_build.set_defaults(func=_cmd_move_build)

    p_ma = sub.add_parser(
        "move-analyze",
        help="Run move-analyzer diagnostics into move-analyzer.json",
    )
    p_ma.add_argument("package", type=Path, help="Path to the Move package")
    p_ma.add_argument("--skip-tools", action="store_true", help="Do not invoke move-analyzer")
    p_ma.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_ma.set_defaults(func=_cmd_move_analyzer)

    p_det = sub.add_parser(
        "move-detect",
        help="Run the Move static detectors over a package into findings.json",
    )
    p_det.add_argument("package", type=Path, help="Path to the Move package")
    p_det.add_argument("--chain", default=None, help="Force target chain (aptos/sui)")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_move_detect)

    p_prove = sub.add_parser(
        "move-prove",
        help="Generate Move Prover specs or run the prover into prover.json",
    )
    p_prove.add_argument("package", type=Path, help="Path to the Move package")
    p_prove.add_argument(
        "--gen-specs", action="store_true", dest="gen_specs",
        help="Write a spec skeleton instead of running the prover",
    )
    p_prove.add_argument("--skip-tools", action="store_true", help="Do not invoke the prover")
    p_prove.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_prove.set_defaults(func=_cmd_move_prove)

    p_fuzz = sub.add_parser(
        "move-fuzz",
        help="Run the Move test harness and ingest failures into fuzz.json",
    )
    p_fuzz.add_argument("package", type=Path, help="Path to the Move package")
    p_fuzz.add_argument("--chain", default="aptos", help="Target chain (aptos/sui)")
    p_fuzz.add_argument("--skip-tools", action="store_true", help="Do not invoke the tool")
    p_fuzz.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fuzz.set_defaults(func=_cmd_move_fuzz)

    p_fg = sub.add_parser(
        "move-fuzz-gen",
        help=(
            "Generate a Move #[test] property/fuzz harness scaffold from the entry "
            "functions (the generator half that pairs with move-fuzz)"
        ),
    )
    p_fg.add_argument("package", type=Path, help="Path to the Move package")
    p_fg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory to write the harness scaffold to (default: <package>/tests)",
    )
    p_fg.set_defaults(func=_cmd_move_fuzz_gen)

    p_tm = sub.add_parser(
        "move-threat-model",
        help="Build the Move (Aptos/Sui) p2 threat model into threat-model.json",
    )
    p_tm.add_argument("package", type=Path, help="Path to the Move package")
    p_tm.add_argument("--chain", default=None, help="Force target chain (aptos/sui)")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_move_threat_model)

    p_prover = sub.add_parser(
        "move-prover",
        help="Formal verification (p5): generate invariant-driven Move Prover "
        "specs and run `move prove` into move-prover.json",
    )
    p_prover.add_argument("package", type=Path, help="Path to the Move package")
    p_prover.add_argument("--chain", default=None, help="Force target chain (aptos/sui)")
    p_prover.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke the prover",
    )
    p_prover.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_prover.set_defaults(func=_cmd_move_prover)

    p_exp = sub.add_parser(
        "move-exploit-gen",
        help="Generate Move exploit-PoC scaffolds from findings.json into exploit-prep.json",
    )
    p_exp.add_argument("package", type=Path, help="Path to the Move package")
    p_exp.add_argument("--chain", default=None, help="Force target chain (aptos/sui)")
    p_exp.add_argument(
        "--findings", type=Path, default=None,
        help="Path to findings.json (default: <output-dir>/move/findings.json)",
    )
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_move_exploit_gen)

    p_run = sub.add_parser(
        "move-run",
        help="One-command Move pipeline: init → fingerprint → threat-model → "
        "detect → exploit-gen → move-prover (+ optional findings bridge)",
    )
    p_run.add_argument("package", type=Path, help="Path to the Move package")
    p_run.add_argument("--chain", default=None, help="Force target chain (aptos/sui)")
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <package>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke external toolchains (e.g. the Move prover binary)",
    )
    p_run.add_argument(
        "--bridge", action="store_true",
        help="Also fold findings.json into validated-findings.json via pack_bridge",
    )
    p_run.set_defaults(func=_cmd_move_run, skip_tools=True)

    p_tax = sub.add_parser(
        "move-taxonomy",
        help="List the Move (Aptos/Sui) vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_move_taxonomy)
