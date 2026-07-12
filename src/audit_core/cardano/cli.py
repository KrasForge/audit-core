"""Cardano pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main
CLI calls once. All Cardano subcommands are added here so the main ``cli.py``
need only reference the pack by name, keeping the seam intact.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
CARDANO_DIR = "cardano"


def _cmd_cardano_init(args: argparse.Namespace) -> None:
    from audit_core.cardano.artefacts import init_cardano_output

    out = init_cardano_output(args.output, force=args.force)
    print(out)


def _cmd_cardano_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    fp = run_fingerprint(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CARDANO_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_cardano_doctor(args: argparse.Namespace) -> None:
    import audit_core.cardano.integrations.build  # noqa: F401  (registers ToolSpecs)
    import audit_core.cardano.integrations.check  # noqa: F401
    from audit_core.cardano.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:16} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_cardano_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.integrations.build import run_build

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_build(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CARDANO_DIR / "build.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cardano_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.checks import run_findings
    from audit_core.cardano.detectors import DetectorContext
    from audit_core.cardano.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_program(program)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources]
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CARDANO_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cardano_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    payload = run_threat_model(program)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CARDANO_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cardano_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, output_dir=output_dir)

    out_path = (output_dir / CARDANO_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cardano_dynamic(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.dynamic.run import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_dynamic(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CARDANO_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_cardano_fuzz_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.dynamic.fuzz_gen import write_fuzz_tests
    from audit_core.cardano.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    validators = [
        v["name"]
        for v in run_fingerprint(program).get("validators", [])
        if isinstance(v, dict) and v.get("name")
    ]
    out_dir = (args.output_dir or (program / "tests")).resolve()
    for p in write_fuzz_tests(validators, out_dir):
        print(p)


def _cmd_cardano_prove(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.prove import write_harness
    from audit_core.cardano.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    invariants = [
        i for i in run_threat_model(program).get("invariants", []) if isinstance(i, dict)
    ]
    out_dir = (args.output_dir or (program / "tests")).resolve()
    for p in write_harness(invariants, out_dir):
        print(p)


def _cmd_cardano_blueprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.cardano.blueprint import load_blueprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    bp = load_blueprint(program, args.path)
    if bp is not None:
        payload = bp.to_dict()
    else:
        payload = {
            "title": "", "validators": [], "definitions": [],
            "note": "no CIP-57 plutus.json found — run `aiken build` first",
        }

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / CARDANO_DIR / "blueprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_cardano_run(args: argparse.Namespace) -> None:
    """One-command pipeline: init -> fingerprint -> threat-model -> detect ->
    build -> check -> exploit-gen -> bridge.

    Each step is isolated in its own try/except so a failure is logged and the
    pipeline continues. All artefacts land under ``<output_dir>/cardano/``.
    Tool-invoking steps (build, check) skip external tools by default for a
    fast one-command run and degrade gracefully when ``aiken`` is absent.
    """
    import sys

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    pack_out = (output_dir / CARDANO_DIR).resolve()
    skip_tools = bool(getattr(args, "skip_tools", True))

    written: list[str] = []
    errors: list[str] = []

    def _step(name: str) -> None:
        print(f"[cardano-run] {name}", file=sys.stderr)

    def _write(name: str, payload: object) -> None:
        out_path = pack_out / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    # 1. init — scaffold blank artefact templates into the output tree.
    try:
        _step("init")
        from audit_core.cardano.artefacts import init_cardano_output

        init_cardano_output(output_dir)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"init: {exc}")
        print(f"[cardano-run] init failed: {exc}", file=sys.stderr)

    # 1b. fingerprint — validator/purpose + datum/redeemer type recovery.
    try:
        _step("fingerprint")
        from audit_core.cardano.fingerprint import run_fingerprint

        _write("fingerprint.json", run_fingerprint(program))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"fingerprint: {exc}")
        print(f"[cardano-run] fingerprint failed: {exc}", file=sys.stderr)

    # 2. threat-model (p2)
    try:
        _step("threat-model")
        from audit_core.cardano.threat_model import run_threat_model

        _write("threat-model.json", run_threat_model(program))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"threat-model: {exc}")
        print(f"[cardano-run] threat-model failed: {exc}", file=sys.stderr)

    # 3. detect (findings source scan)
    findings_payload: dict = {}
    try:
        _step("detect")
        from audit_core.cardano.checks import run_findings
        from audit_core.cardano.detectors import DetectorContext
        from audit_core.cardano.source import load_program

        sources = load_program(program)
        ctx = DetectorContext.from_sources(
            program, [(sf.path, sf.text) for sf in sources]
        )
        findings_payload = run_findings(ctx)
        _write("findings.json", findings_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"detect: {exc}")
        print(f"[cardano-run] detect failed: {exc}", file=sys.stderr)

    # 3b. build — compile to the Plutus blueprint (tool skipped by default).
    try:
        _step("build")
        from audit_core.cardano.integrations.build import run_build

        _write("build.json", run_build(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"build: {exc}")
        print(f"[cardano-run] build failed: {exc}", file=sys.stderr)

    # 3c. check — type-check + in-language test suite (tool skipped by default).
    try:
        _step("check")
        from audit_core.cardano.integrations.check import run_check

        _write("check.json", run_check(program, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"check: {exc}")
        print(f"[cardano-run] check failed: {exc}", file=sys.stderr)

    # 4. exploit-gen (p6)
    try:
        _step("exploit-gen")
        from audit_core.cardano.exploit import run_exploit_gen

        exp_payload = run_exploit_gen(program, output_dir=output_dir)
        _write("exploit-prep.json", exp_payload)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"exploit-gen: {exc}")
        print(f"[cardano-run] exploit-gen failed: {exc}", file=sys.stderr)

    # 5. bridge findings into the engine's validated-findings shape (p7 seam).
    try:
        _step("bridge")
        from audit_core.pack_bridge import bridge_findings

        bridged = bridge_findings(findings_payload, pack=CARDANO_DIR)
        _write("validated-findings.json", bridged)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"bridge: {exc}")
        print(f"[cardano-run] bridge failed: {exc}", file=sys.stderr)

    counts = findings_payload.get("counts", {}) if isinstance(findings_payload, dict) else {}
    summary = {
        "pack": CARDANO_DIR,
        "program": str(program),
        "outputDir": str(pack_out),
        "artefacts": sorted(set(written)),
        "findingCounts": counts,
        "errors": errors,
    }
    _write("run-summary.json", summary)
    print(json.dumps(summary, indent=2))


def _cmd_cardano_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.cardano.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:26} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Cardano pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "cardano-init",
        help="Scaffold the cardano pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_cardano_init)

    p_fp = sub.add_parser(
        "cardano-fingerprint",
        help="Fingerprint an Aiken program (validators, handler purposes, "
             "datum/redeemer types, aiken.toml deps) into fingerprint.json",
    )
    p_fp.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.set_defaults(func=_cmd_cardano_fingerprint)

    p_doc = sub.add_parser(
        "cardano-doctor",
        help="Report which cardano pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_cardano_doctor)

    p_build = sub.add_parser(
        "cardano-build",
        help="Compile the Aiken project to its Plutus blueprint (aiken build) "
             "into build.json",
    )
    p_build.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_build.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_build.add_argument(
        "--skip-tools", action="store_true",
        help="Do not invoke aiken; only report existing artefacts",
    )
    p_build.set_defaults(func=_cmd_cardano_build)

    p_det = sub.add_parser(
        "cardano-detect",
        help="Run the cardano static detectors over a program into findings.json",
    )
    p_det.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_cardano_detect)

    p_tm = sub.add_parser(
        "cardano-threat-model",
        help="Build the cardano p2 threat model over a program into threat-model.json",
    )
    p_tm.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_cardano_threat_model)

    p_exp = sub.add_parser(
        "cardano-exploit-gen",
        help=(
            "Generate p6 exploit-PoC scaffolds from findings.json into "
            "cardano/exploit-prep.json (+ Aiken test stubs under cardano/exploits/)"
        ),
    )
    p_exp.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_cardano_exploit_gen)

    p_dyn = sub.add_parser(
        "cardano-dynamic",
        help="Run aiken check and ingest individual failing tests into dynamic.json",
    )
    p_dyn.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_dyn.add_argument("--skip-tools", action="store_true", help="Do not invoke aiken check")
    p_dyn.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_dyn.set_defaults(func=_cmd_cardano_dynamic)

    p_prove = sub.add_parser(
        "cardano-prove",
        help=(
            "Generate Aiken `test` invariant property-harnesses from the p2 threat "
            "model (the pragmatic prover substitute — no turnkey Plutus prover)"
        ),
    )
    p_prove.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_prove.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory to write the harness scaffold to (default: <program>/tests)",
    )
    p_prove.set_defaults(func=_cmd_cardano_prove)

    p_fg = sub.add_parser(
        "cardano-fuzz-gen",
        help="Generate an Aiken property-fuzz test scaffold from the validators",
    )
    p_fg.add_argument("program", type=Path, help="Path to the Aiken program or workspace")
    p_fg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Directory to write the fuzz tests to (default: <program>/tests)",
    )
    p_fg.set_defaults(func=_cmd_cardano_fuzz_gen)

    p_bp = sub.add_parser(
        "cardano-blueprint",
        help="Parse the CIP-57 plutus.json blueprint (validators + schemas) into blueprint.json",
    )
    p_bp.add_argument("program", type=Path, help="Path to the Aiken program or workspace")
    p_bp.add_argument(
        "--path", type=Path, default=None,
        help="Path to plutus.json (default: auto-discover)",
    )
    p_bp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_bp.set_defaults(func=_cmd_cardano_blueprint)

    p_run = sub.add_parser(
        "cardano-run",
        help=(
            "One-command pipeline: init -> fingerprint -> threat-model -> "
            "detect -> build -> check -> exploit-gen -> bridge, writing all "
            "artefacts under cardano/"
        ),
    )
    p_run.add_argument(
        "program", type=Path, help="Path to the Aiken program or workspace"
    )
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", dest="skip_tools", action="store_true", default=True,
        help="Skip invoking aiken for build/check (default: skipped for a "
             "fast run)",
    )
    p_run.set_defaults(func=_cmd_cardano_run)

    p_tax = sub.add_parser(
        "cardano-taxonomy",
        help="List the cardano vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_cardano_taxonomy)
