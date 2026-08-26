"""Circom pack command registration.

The pack exposes a single ``register(subparsers)`` entry point that the main CLI
calls once. All Circom subcommands are added here so the main ``cli.py`` need
only reference the pack by name, keeping the seam intact.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

_DEFAULT_OUTPUT_DIR = "audit-output"
CIRCOM_DIR = "circom"


def _resolve(args: argparse.Namespace) -> tuple[Path, Path]:
    """``(circuit_dir, pack_out)``, exiting when the target is not a directory."""
    import sys

    circuit = args.circuit.resolve()
    if not circuit.is_dir():
        sys.exit(f"error: {circuit} is not a directory")
    output_dir = (args.output_dir or (circuit / _DEFAULT_OUTPUT_DIR)).resolve()
    return circuit, (output_dir / CIRCOM_DIR).resolve()


def _write(pack_out: Path, name: str, payload: object) -> None:
    out_path = pack_out / name
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2))


def _cmd_circom_init(args: argparse.Namespace) -> None:
    from audit_core.circom.artefacts import init_circom_output

    print(init_circom_output(args.output, force=args.force))


def _cmd_circom_doctor(args: argparse.Namespace) -> None:
    from audit_core.circom.toolspec import doctor

    report = doctor()
    if getattr(args, "json", False):
        print(json.dumps(report, indent=2))
        return
    for t in report:
        mark = "ok " if t["available"] else "MISSING"
        print(f"[{mark}] {t['name']:14} ({t['binary']}) - {t['purpose']}")
        if not t["available"] and t["installHint"]:
            print(f"          install: {t['installHint']}")


def _cmd_circom_fingerprint(args: argparse.Namespace) -> None:
    from audit_core.circom.fingerprint import run_fingerprint

    circuit, pack_out = _resolve(args)
    payload = run_fingerprint(circuit)
    _write(pack_out, "fingerprint.json", payload)
    print(json.dumps(payload, indent=2))


def _cmd_circom_threat_model(args: argparse.Namespace) -> None:
    from audit_core.circom.threat_model import run_threat_model

    circuit, pack_out = _resolve(args)
    payload = run_threat_model(circuit)
    _write(pack_out, "threat-model.json", payload)
    print(json.dumps(payload, indent=2))


def _detect(circuit: Path, *, skip_tools: bool) -> dict:
    """The detect step: the pack's own checks plus the wrapped circomspect."""
    from audit_core.circom.checks import run_findings
    from audit_core.circom.detectors import DetectorContext
    from audit_core.circom.integrations.circomspect import run_circomspect
    from audit_core.circom.source import load_circuits

    sources = load_circuits(circuit)
    ctx = DetectorContext.from_sources(
        circuit, [(sf.path, sf.text) for sf in sources])
    envelope, tool_findings = run_circomspect(circuit, skip_tools=skip_tools)
    return run_findings(ctx, tools=[envelope], tool_findings=tool_findings)


def _cmd_circom_detect(args: argparse.Namespace) -> None:
    circuit, pack_out = _resolve(args)
    payload = _detect(circuit, skip_tools=args.skip_tools)
    _write(pack_out, "findings.json", payload)
    print(json.dumps(payload, indent=2))


def _cmd_circom_exploit_gen(args: argparse.Namespace) -> None:
    from audit_core.circom.exploit import run_exploit_gen

    circuit, pack_out = _resolve(args)
    payload = run_exploit_gen(circuit, output_dir=pack_out.parent)
    _write(pack_out, "exploit-prep.json", payload)
    print(json.dumps(payload, indent=2))


def _cmd_circom_prove(args: argparse.Namespace) -> None:
    from audit_core.circom.dynamic.prover import run_prove

    circuit, pack_out = _resolve(args)
    payload = run_prove(circuit, skip_tools=args.skip_tools)
    _write(pack_out, "prove.json", payload)
    print(json.dumps(payload, indent=2))


def _cmd_circom_taxonomy(args: argparse.Namespace) -> None:
    from audit_core.circom.taxonomy import CATEGORIES, ids

    if getattr(args, "json", False):
        print(json.dumps(
            [{"id": c.id, "title": c.title,
              "defaultSeverity": c.default_severity, "summary": c.summary,
              "references": c.references}
             for c in CATEGORIES.values()], indent=2))
        return
    for cid in ids():
        cat = CATEGORIES[cid]
        print(f"{cat.default_severity:6} {cat.id:26} {cat.title}")


def _cmd_circom_run(args: argparse.Namespace) -> None:
    """One-command pipeline: init → fingerprint → threat-model → detect →
    exploit-gen → prove → bridge.

    Each step is isolated in its own try/except so a failure is logged and the
    pipeline continues. All artefacts land under ``<output_dir>/circom/``.
    """
    import sys

    circuit, pack_out = _resolve(args)
    output_dir = pack_out.parent
    skip_tools = bool(getattr(args, "skip_tools", False))

    written: list[str] = []
    errors: list[str] = []

    def _step(name: str) -> None:
        print(f"[circom-run] {name}", file=sys.stderr)

    def _emit(name: str, payload: object) -> None:
        _write(pack_out, name, payload)
        written.append(name)

    try:
        _step("init")
        from audit_core.circom.artefacts import init_circom_output

        init_circom_output(output_dir)
    except Exception as exc:  # noqa: BLE001 — log and continue
        errors.append(f"init: {exc}")

    try:
        _step("fingerprint")
        from audit_core.circom.fingerprint import run_fingerprint

        _emit("fingerprint.json", run_fingerprint(circuit))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"fingerprint: {exc}")

    try:
        _step("threat-model")
        from audit_core.circom.threat_model import run_threat_model

        _emit("threat-model.json", run_threat_model(circuit))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"threat-model: {exc}")

    findings_payload: dict = {}
    try:
        _step("detect")
        findings_payload = _detect(circuit, skip_tools=skip_tools)
        _emit("findings.json", findings_payload)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"detect: {exc}")

    try:
        _step("exploit-gen")
        from audit_core.circom.exploit import run_exploit_gen

        _emit("exploit-prep.json", run_exploit_gen(circuit, output_dir=output_dir))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"exploit-gen: {exc}")

    try:
        _step("prove")
        from audit_core.circom.dynamic.prover import run_prove

        _emit("prove.json", run_prove(circuit, skip_tools=skip_tools))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"prove: {exc}")

    try:
        _step("bridge")
        from audit_core.pack_bridge import bridge_findings

        _emit("validated-findings.json",
              bridge_findings(findings_payload, pack=CIRCOM_DIR))
    except Exception as exc:  # noqa: BLE001
        errors.append(f"bridge: {exc}")

    counts = findings_payload.get("counts", {}) if isinstance(findings_payload, dict) else {}
    summary = {
        "pack": CIRCOM_DIR,
        "circuit": str(circuit),
        "outputDir": str(pack_out),
        "artefacts": sorted(set(written)),
        "findingCounts": counts,
        "errors": errors,
    }
    _emit("run-summary.json", summary)
    print(json.dumps(summary, indent=2))


def _add_target(p: argparse.ArgumentParser) -> None:
    p.add_argument("circuit", type=Path, help="Path to the circuit repository")
    p.add_argument(
        "--output-dir", type=Path, default=None,
        help="Audit output directory (default: <circuit>/audit-output)")


def register(sub: argparse._SubParsersAction) -> None:
    """Register every ``circom-*`` subcommand on the shared parser."""
    p_init = sub.add_parser(
        "circom-init",
        help="Scaffold the circom pack output directory with blank templates")
    p_init.add_argument("output", type=Path, nargs="?",
                        default=Path(_DEFAULT_OUTPUT_DIR),
                        help=f"Output directory (default: ./{_DEFAULT_OUTPUT_DIR})")
    p_init.add_argument("--force", action="store_true",
                        help="Overwrite existing artefacts")
    p_init.set_defaults(func=_cmd_circom_init)

    p_doc = sub.add_parser(
        "circom-doctor",
        help="Report which Circom tools are installed (circomspect, circom, snarkjs)")
    p_doc.add_argument("--json", action="store_true", help="Emit JSON")
    p_doc.set_defaults(func=_cmd_circom_doctor)

    p_fp = sub.add_parser(
        "circom-fingerprint",
        help="Phase 1: templates, signal interface, entry point, includes, "
             "ceremony artefacts. Writes circom/fingerprint.json")
    _add_target(p_fp)
    p_fp.set_defaults(func=_cmd_circom_fingerprint)

    p_tm = sub.add_parser(
        "circom-threat-model",
        help="Phase 2: prover/verifier trust boundaries and the circuit's "
             "soundness invariants. Writes circom/threat-model.json")
    _add_target(p_tm)
    p_tm.set_defaults(func=_cmd_circom_threat_model)

    p_det = sub.add_parser(
        "circom-detect",
        help="Phase 3: the pack's ZK checks plus wrapped circomspect. "
             "Writes circom/findings.json")
    _add_target(p_det)
    p_det.add_argument("--skip-tools", action="store_true",
                       help="Skip circomspect (source-only run)")
    p_det.set_defaults(func=_cmd_circom_detect)

    p_exp = sub.add_parser(
        "circom-exploit-gen",
        help="Phase 6: witness-forgery scaffolds for the forgeable findings. "
             "Writes circom/exploit-prep.json")
    _add_target(p_exp)
    p_exp.set_defaults(func=_cmd_circom_exploit_gen)

    p_prove = sub.add_parser(
        "circom-prove",
        help="Phase 5: compile the circuit and verify the ceremony transcript. "
             "Writes circom/prove.json")
    _add_target(p_prove)
    p_prove.add_argument("--skip-tools", action="store_true",
                         help="Skip circom/snarkjs (report the skip)")
    p_prove.set_defaults(func=_cmd_circom_prove)

    p_tax = sub.add_parser(
        "circom-taxonomy", help="List the Circom vulnerability taxonomy")
    p_tax.add_argument("--json", action="store_true", help="Emit JSON")
    p_tax.set_defaults(func=_cmd_circom_taxonomy)

    p_run = sub.add_parser(
        "circom-run",
        help="One-command pack pipeline: fingerprint -> threat-model -> detect "
             "-> exploit-gen -> prove -> bridge into the p7 seam")
    _add_target(p_run)
    p_run.add_argument("--skip-tools", action="store_true",
                       help="Skip external tools throughout")
    p_run.set_defaults(func=_cmd_circom_run)
