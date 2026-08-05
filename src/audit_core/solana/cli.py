"""Solana pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main
CLI calls once. All Solana subcommands are added here so the EVM ``cli.py`` need
only reference the pack by name, keeping the seam intact: none of the EVM phase
handlers are touched, and removing this one call removes the whole pack.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"


def _cmd_solana_init(args: argparse.Namespace) -> None:
    from audit_core.solana.artefacts import init_solana_output

    out = init_solana_output(args.output, force=args.force)
    print(out)


def _cmd_solana_fingerprint(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.fingerprint import run_fingerprint

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    fp = run_fingerprint(program, idl_path=args.idl)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOLANA_DIR / "fingerprint.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp, indent=2))
    print(json.dumps(fp, indent=2))


def _cmd_solana_detect(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.checks import run_findings
    from audit_core.solana.detectors import DetectorContext
    from audit_core.solana.fingerprint import _load_idl
    from audit_core.solana.source import load_program

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    sources = load_program(program)
    idl = _load_idl(program, args.idl)
    ctx = DetectorContext.from_sources(
        program, [(sf.path, sf.text) for sf in sources], idl
    )
    payload = run_findings(ctx)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOLANA_DIR / "findings.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_solana_exploit_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.exploit import run_exploit_gen

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    payload = run_exploit_gen(program, idl_path=args.idl, output_dir=output_dir)

    out_path = (output_dir / SOLANA_DIR / "exploit-prep.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))
    print(json.dumps(payload, indent=2))


def _cmd_solana_threat_model(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    tm = run_threat_model(program, idl_path=args.idl)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOLANA_DIR / "threat-model.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(tm, indent=2))
    print(json.dumps(tm, indent=2))


def _cmd_solana_doctor(args: argparse.Namespace) -> None:
    import audit_core.solana.integrations  # noqa: F401  (registers ToolSpecs)
    from audit_core.solana.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:20} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_solana_build(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.integrations.build import run_build

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_build(program, skip_tools=args.skip_tools)
    print(json.dumps(result, indent=2))


def _cmd_solana_cargo_audit(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.integrations.cargo_audit import run_cargo_audit

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_cargo_audit(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOLANA_DIR / "cargo-audit.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_solana_sec3(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.integrations.sec3 import run_sec3

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_sec3(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOLANA_DIR / "sec3-xray.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_solana_soteria(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.integrations.soteria import run_soteria

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_soteria(program, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOLANA_DIR / "soteria.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_solana_trident_gen(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.dynamic.trident import write_harness
    from audit_core.solana.fingerprint import _load_idl

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    idl = _load_idl(program, args.idl)
    if idl is None:
        sys.exit("error: no Anchor IDL found; pass --idl or build the program first")

    out_dir = (args.output_dir or (program / "trident-tests")).resolve()
    written = write_harness(idl, out_dir)
    for p in written:
        print(p)


def _cmd_solana_dynamic(args: argparse.Namespace) -> None:
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.dynamic.run import run_dynamic

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")
    result = run_dynamic(program, tool=args.tool, skip_tools=args.skip_tools)

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    out_path = (output_dir / SOLANA_DIR / "dynamic.json").resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))


def _cmd_solana_kani(args: argparse.Namespace) -> None:
    import sys

    from audit_core.rust_wasm.kani import run_kani
    from audit_core.solana.artefacts import SOLANA_DIR
    from audit_core.solana.threat_model import run_threat_model

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = args.output_dir or (program / _DEFAULT_OUTPUT_DIR)
    tm_path = (output_dir / SOLANA_DIR / "threat-model.json").resolve()
    invariants: list[dict] = []
    if tm_path.is_file():
        try:
            invariants = json.loads(tm_path.read_text()).get("invariants", [])
        except (json.JSONDecodeError, ValueError):
            invariants = []
    if not invariants:
        invariants = run_threat_model(program, idl_path=args.idl).get("invariants", [])

    payload = run_kani(
        program,
        invariants=invariants,
        output_dir=output_dir,
        skip_tools=args.skip_tools,
        pack=SOLANA_DIR,
    )
    print(json.dumps(payload, indent=2))


def _cmd_solana_run(args: argparse.Namespace) -> None:
    """One-command Solana pipeline: run every pack phase over a program.

    Each phase is wrapped so a single failure logs and continues, letting one
    invocation produce the full artefact set (fingerprint → threat-model →
    detect → exploit-gen → kani → engine bridge). Reuses the same underlying
    ``run_*`` functions as the individual subcommands.
    """
    import sys

    from audit_core.solana.artefacts import SOLANA_DIR, init_solana_output

    program = args.program.resolve()
    if not program.is_dir():
        sys.exit(f"error: {program} is not a directory")

    output_dir = (args.output_dir or (program / _DEFAULT_OUTPUT_DIR)).resolve()
    solana_out = (output_dir / SOLANA_DIR).resolve()
    idl: Path | None = args.idl

    written: list[str] = []
    errors: list[str] = []
    severity_counts: dict[str, int] = {}

    def _write(name: str, payload: object) -> None:
        out_path = (solana_out / name).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2))
        written.append(name)

    # ── init output tree ────────────────────────────────────────────────
    try:
        init_solana_output(output_dir, force=False)
    except Exception as exc:  # noqa: BLE001  (log + continue)
        errors.append(f"init: {exc}")

    # ── fingerprint ─────────────────────────────────────────────────────
    try:
        from audit_core.solana.fingerprint import run_fingerprint

        _write("fingerprint.json", run_fingerprint(program, idl_path=idl))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"fingerprint: {exc}")

    # ── threat model ────────────────────────────────────────────────────
    invariants: list[dict] = []
    try:
        from audit_core.solana.threat_model import run_threat_model

        tm = run_threat_model(program, idl_path=idl)
        invariants = tm.get("invariants", [])
        _write("threat-model.json", tm)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"threat-model: {exc}")

    # ── detect (static findings) ────────────────────────────────────────
    try:
        from audit_core.solana.checks import run_findings
        from audit_core.solana.detectors import DetectorContext
        from audit_core.solana.fingerprint import _load_idl
        from audit_core.solana.source import load_program

        sources = load_program(program)
        loaded_idl = _load_idl(program, idl)
        ctx = DetectorContext.from_sources(
            program, [(sf.path, sf.text) for sf in sources], loaded_idl
        )
        findings_payload = run_findings(ctx)
        severity_counts = dict(findings_payload.get("counts", {}))
        _write("findings.json", findings_payload)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"detect: {exc}")

    # ── exploit generation ──────────────────────────────────────────────
    try:
        from audit_core.solana.exploit import run_exploit_gen

        _write(
            "exploit-prep.json",
            run_exploit_gen(program, idl_path=idl, output_dir=output_dir),
        )
    except Exception as exc:  # noqa: BLE001
        errors.append(f"exploit-gen: {exc}")

    # ── kani prover (skip_tools defaults on; degrades gracefully) ───────
    try:
        from audit_core.rust_wasm.kani import run_kani
        from audit_core.solana.threat_model import run_threat_model

        kani_invariants = invariants or run_threat_model(
            program, idl_path=idl
        ).get("invariants", [])
        run_kani(
            program,
            invariants=kani_invariants,
            output_dir=output_dir,
            skip_tools=args.skip_tools,
            pack=SOLANA_DIR,
        )
        written.append("kani.json")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"kani: {exc}")

    # ── bridge findings into the engine (validated-findings.json) ───────
    try:
        from audit_core.pack_bridge import bridge_findings

        findings_path = (solana_out / "findings.json").resolve()
        if findings_path.is_file():
            findings_json = json.loads(findings_path.read_text())
            bridged = bridge_findings(findings_json, pack=SOLANA_DIR)
            vf_path = (
                output_dir / "p6_exploit_development" / "validated-findings.json"
            ).resolve()
            vf_path.parent.mkdir(parents=True, exist_ok=True)
            vf_path.write_text(json.dumps(bridged, indent=2))
            written.append("p6_exploit_development/validated-findings.json")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"bridge: {exc}")

    # ── tool availability ───────────────────────────────────────────────
    tools_available: list[str] = []
    try:
        import audit_core.solana.integrations  # noqa: F401  (registers ToolSpecs)
        from audit_core.solana.toolspec import doctor

        for tool in doctor():
            mark = "ok" if tool["available"] else "missing"
            tools_available.append(f"{tool['name']} ({mark})")
    except Exception as exc:  # noqa: BLE001
        errors.append(f"doctor: {exc}")

    # ── summary ─────────────────────────────────────────────────────────
    print(f"solana-run: {program.name}, output in {solana_out}")
    print(f"  artefacts written ({len(written)}):")
    for name in written:
        print(f"    - {name}")
    sev_line = ", ".join(
        f"{k}={severity_counts.get(k, 0)}"
        for k in ("high", "medium", "low", "info")
    )
    print(f"  finding counts: {sev_line}")
    if tools_available:
        print(f"  tools available: {', '.join(tools_available)}")
    if errors:
        print(f"  errors ({len(errors)}):")
        for err in errors:
            print(f"    - {err}")


def _cmd_solana_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.solana.taxonomy import CATEGORIES, ids

    rows = [CATEGORIES[i] for i in ids()]
    if getattr(args, "json", False):
        print(json.dumps([c.__dict__ for c in rows], indent=2))
        return
    for c in rows:
        print(f"{c.id:28} {c.default_severity:6} {c.title}")


def register(sub: argparse._SubParsersAction) -> None:
    """Add the Solana pack subcommands to *sub*."""
    p_init = sub.add_parser(
        "solana-init",
        help="Scaffold the Solana pack output tree with blank artefact templates",
    )
    p_init.add_argument(
        "output", type=Path, nargs="?", default=Path(_DEFAULT_OUTPUT_DIR),
        help=f"Audit output directory (default: ./{_DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")
    p_init.set_defaults(func=_cmd_solana_init)

    p_fp = sub.add_parser(
        "solana-fingerprint",
        help="Fingerprint a Solana program (IDL + source scan) into fingerprint.json",
    )
    p_fp.add_argument("program", type=Path, help="Path to the Solana program / workspace")
    p_fp.add_argument("--idl", type=Path, default=None, help="Explicit Anchor IDL path")
    p_fp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_fp.add_argument(
        "--skip-tools", action="store_true",
        help="Source-only fingerprint; do not invoke external toolchains",
    )
    p_fp.set_defaults(func=_cmd_solana_fingerprint)

    p_det = sub.add_parser(
        "solana-detect",
        help="Run the Solana static detectors over a program into findings.json",
    )
    p_det.add_argument("program", type=Path, help="Path to the Solana program / workspace")
    p_det.add_argument("--idl", type=Path, default=None, help="Explicit Anchor IDL path")
    p_det.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_det.set_defaults(func=_cmd_solana_detect)

    p_tm = sub.add_parser(
        "solana-threat-model",
        help="Build the p2 threat model (actors, trust boundaries, invariants) into threat-model.json",
    )
    p_tm.add_argument("program", type=Path, help="Path to the Solana program / workspace")
    p_tm.add_argument("--idl", type=Path, default=None, help="Explicit Anchor IDL path")
    p_tm.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_tm.set_defaults(func=_cmd_solana_threat_model)

    p_exp = sub.add_parser(
        "solana-exploit-gen",
        help="Generate Anchor/TS exploit PoC stubs from findings into exploit-prep.json",
    )
    p_exp.add_argument("program", type=Path, help="Path to the Solana program / workspace")
    p_exp.add_argument("--idl", type=Path, default=None, help="Explicit Anchor IDL path")
    p_exp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_exp.set_defaults(func=_cmd_solana_exploit_gen)

    p_doc = sub.add_parser(
        "solana-doctor",
        help="Report which Solana pack tools are available on PATH",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit as JSON")
    p_doc.set_defaults(func=_cmd_solana_doctor)

    p_build = sub.add_parser(
        "solana-build",
        help="Build a Solana program (anchor build / cargo build-sbf)",
    )
    p_build.add_argument("program", type=Path, help="Path to the program / workspace")
    p_build.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke the toolchain"
    )
    p_build.set_defaults(func=_cmd_solana_build)

    p_ca = sub.add_parser(
        "solana-cargo-audit",
        help="Run cargo-audit over the program crates into cargo-audit.json",
    )
    p_ca.add_argument("program", type=Path, help="Path to the program / workspace")
    p_ca.add_argument(
        "--skip-tools", action="store_true", help="Do not invoke cargo-audit"
    )
    p_ca.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_ca.set_defaults(func=_cmd_solana_cargo_audit)

    p_sec3 = sub.add_parser(
        "solana-sec3",
        help="Run Sec3 X-ray static analysis into sec3-xray.json",
    )
    p_sec3.add_argument("program", type=Path, help="Path to the program / workspace")
    p_sec3.add_argument("--skip-tools", action="store_true", help="Do not invoke X-ray")
    p_sec3.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_sec3.set_defaults(func=_cmd_solana_sec3)

    p_sot = sub.add_parser(
        "solana-soteria",
        help="Run Soteria static analysis into soteria.json",
    )
    p_sot.add_argument("program", type=Path, help="Path to the program / workspace")
    p_sot.add_argument("--skip-tools", action="store_true", help="Do not invoke Soteria")
    p_sot.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_sot.set_defaults(func=_cmd_solana_soteria)

    p_tg = sub.add_parser(
        "solana-trident-gen",
        help="Generate a Trident invariant-fuzz harness from the IDL",
    )
    p_tg.add_argument("program", type=Path, help="Path to the program / workspace")
    p_tg.add_argument("--idl", type=Path, default=None, help="Explicit Anchor IDL path")
    p_tg.add_argument(
        "--output-dir", type=Path, default=None,
        help="Harness output dir (default: <program>/trident-tests)",
    )
    p_tg.set_defaults(func=_cmd_solana_trident_gen)

    p_dyn = sub.add_parser(
        "solana-dynamic",
        help="Run anchor test / Trident and ingest violations into dynamic.json",
    )
    p_dyn.add_argument("program", type=Path, help="Path to the program / workspace")
    p_dyn.add_argument(
        "--tool", choices=["anchor", "trident"], default="anchor",
        help="Dynamic tool to run (default: anchor)",
    )
    p_dyn.add_argument("--skip-tools", action="store_true", help="Do not invoke the tool")
    p_dyn.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_dyn.set_defaults(func=_cmd_solana_dynamic)

    p_kani = sub.add_parser(
        "solana-kani",
        help="Generate Kani (p5) proof harnesses from the p2 invariants and run "
             "cargo kani into solana/kani.json (+ harnesses under solana/kani/)",
    )
    p_kani.add_argument("program", type=Path, help="Path to the Solana program / workspace")
    p_kani.add_argument("--idl", type=Path, default=None, help="Explicit Anchor IDL path")
    p_kani.add_argument("--skip-tools", action="store_true", help="Do not invoke cargo kani")
    p_kani.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_kani.set_defaults(func=_cmd_solana_kani)

    p_run = sub.add_parser(
        "solana-run",
        help="Run the whole Solana pack pipeline over a program in one command "
             "(in order: fingerprint, threat-model, detect, exploit-gen, kani, "
             "bridge)",
    )
    p_run.add_argument("program", type=Path, help="Path to the Solana program / workspace")
    p_run.add_argument("--idl", type=Path, default=None, help="Explicit Anchor IDL path")
    p_run.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <program>/{_DEFAULT_OUTPUT_DIR})",
    )
    p_run.add_argument(
        "--skip-tools", action="store_true", default=True,
        help="Do not invoke external toolchains (default: on; the pipeline is "
             "source-only and degrades gracefully when a binary is absent)",
    )
    p_run.set_defaults(func=_cmd_solana_run)

    p_tax = sub.add_parser(
        "solana-taxonomy",
        help="List the Solana/Anchor vulnerability taxonomy",
    )
    p_tax.add_argument("--json", action="store_true", help="Emit as JSON")
    p_tax.set_defaults(func=_cmd_solana_taxonomy)
