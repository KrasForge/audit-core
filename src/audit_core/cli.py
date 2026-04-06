"""audit-core command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_OUTPUT_DIR = "audit-output"


def _load_json(
    explicit: Path | None,
    primary: Path,
    fallback: Path | None,
    label: str,
) -> dict:
    """Try explicit path, then primary, then fallback. Return {} on miss."""
    for p in (explicit, primary, fallback):
        if p is not None and p.exists():
            try:
                return json.loads(p.read_text())
            except (json.JSONDecodeError, OSError) as exc:
                print(f"warning: failed to read {label}: {exc}", file=sys.stderr)
    return {}


def _cmd_init(args: argparse.Namespace) -> None:
    from audit_core.init import init_output

    out = init_output(args.output, force=args.force)
    print(out)


def _cmd_environment_setup(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.environment_setup import (
        run_environment_setup,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    # Resolve output dir — look for existing audit-output, else use <repo>/audit-output
    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope: dict = {}
    scope_path = args.scope or output_dir / "p0_scoping" / "scope.json"
    if not scope_path.exists():
        scope_path = repo / "scope.json"
    if scope_path.exists():
        try:
            scope = json.loads(scope_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read scope.json: {exc}", file=sys.stderr)

    provenance: dict = {}
    prov_path = args.provenance or output_dir / "p0_scoping" / "provenance.json"
    if not prov_path.exists():
        prov_path = repo / "provenance.json"
    if prov_path.exists():
        try:
            provenance = json.loads(prov_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(
                f"warning: failed to read provenance.json: {exc}", file=sys.stderr
            )

    env = run_environment_setup(
        repo,
        scope,
        provenance,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tests=args.skip_tests,
        skip_coverage=args.skip_coverage,
    )

    out_path = output_dir / "p1_fingerprinting" / "environment.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(env.to_dict(), indent=2) + "\n")
    print(json.dumps(env.to_dict(), indent=2))


def _cmd_surface_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.surface_scan import run_surface_scan

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    # Load scope.json
    scope: dict = {}
    scope_path = args.scope or output_dir / "p0_scoping" / "scope.json"
    if not scope_path.exists():
        scope_path = repo / "scope.json"
    if scope_path.exists():
        try:
            scope = json.loads(scope_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(f"warning: failed to read scope.json: {exc}", file=sys.stderr)

    # Load environment.json
    environment: dict = {}
    env_path = args.environment or output_dir / "p1_fingerprinting" / "environment.json"
    if env_path.exists():
        try:
            environment = json.loads(env_path.read_text())
        except (json.JSONDecodeError, OSError) as exc:
            print(
                f"warning: failed to read environment.json: {exc}",
                file=sys.stderr,
            )

    fp = run_surface_scan(
        repo,
        scope,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(fp.to_dict(), indent=2) + "\n")
    print(json.dumps(fp.to_dict(), indent=2))


def _cmd_control_plane_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.control_plane_scan import (
        run_control_plane_scan,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    # Load scope.json
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    # Load fingerprint.json
    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    # Load environment.json
    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    actors = run_control_plane_scan(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p1_fingerprinting" / "actors.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(actors.to_dict(), indent=2) + "\n")
    print(json.dumps(actors.to_dict(), indent=2))


def _cmd_value_flow_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.value_flow_scan import (
        run_value_flow_scan,
    )

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    vf = run_value_flow_scan(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    out_path = output_dir / "p1_fingerprinting" / "value-flow.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(vf.to_dict(), indent=2) + "\n")
    print(json.dumps(vf.to_dict(), indent=2))


def _cmd_dependency_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.dependency_scan import (
        run_dependency_scan,
    )
    from dataclasses import asdict

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    provenance = _load_json(
        args.provenance,
        output_dir / "p0_scoping" / "provenance.json",
        repo / "provenance.json",
        "provenance.json",
    )

    deps = run_dependency_scan(
        repo,
        scope,
        fingerprint,
        provenance,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["dependencies"] = [asdict(d) for d in deps]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    fp_path.write_text(json.dumps(fp_data, indent=2) + "\n")
    print(json.dumps([asdict(d) for d in deps], indent=2))


def _cmd_test_scan(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.test_scan import run_test_scan
    from dataclasses import asdict

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    ts = run_test_scan(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["testScan"] = asdict(ts)
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    fp_path.write_text(json.dumps(fp_data, indent=2) + "\n")
    print(json.dumps(asdict(ts), indent=2))


def _cmd_metadata_fingerprint(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.metadata_fingerprint import (
        run_metadata_fingerprint,
    )
    from dataclasses import asdict

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    fps = run_metadata_fingerprint(
        repo,
        scope,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["metadataFingerprints"] = [asdict(f) for f in fps]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    fp_path.write_text(json.dumps(fp_data, indent=2) + "\n")
    print(json.dumps([asdict(f) for f in fps], indent=2))


def _cmd_selector_fingerprint(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
        run_selector_fingerprint,
    )
    from dataclasses import asdict

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    sfs = run_selector_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["selectorFingerprints"] = [asdict(f) for f in sfs]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    fp_path.write_text(json.dumps(fp_data, indent=2) + "\n")
    print(json.dumps([asdict(f) for f in sfs], indent=2))


def _cmd_abi_fingerprint(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.abi_fingerprint import (
        run_abi_fingerprint,
    )
    from dataclasses import asdict

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    afs = run_abi_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["abiFingerprints"] = [asdict(f) for f in afs]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    fp_path.write_text(json.dumps(fp_data, indent=2) + "\n")
    print(json.dumps([asdict(f) for f in afs], indent=2))


def _cmd_structural_fingerprint(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.structural_fingerprint import (
        run_structural_fingerprint,
    )
    from dataclasses import asdict

    repo = args.repo.resolve()
    if not repo.is_dir():
        sys.exit(f"error: {repo} is not a directory")

    output_dir = args.output_dir
    if output_dir is None:
        output_dir = repo / DEFAULT_OUTPUT_DIR
    output_dir = output_dir.resolve()

    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )

    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )

    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        None,
        "environment.json",
    )

    sfs = run_structural_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["structuralFingerprints"] = [asdict(f) for f in sfs]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    fp_path.write_text(json.dumps(fp_data, indent=2) + "\n")
    print(json.dumps([asdict(f) for f in sfs], indent=2))


def _cmd_similarity_fingerprint(args: argparse.Namespace) -> None:
    from dataclasses import asdict

    from audit_core.phases.p1_fingerprinting.similarity_fingerprint import (
        run_similarity_fingerprint,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    environment = _load_json(
        args.environment,
        output_dir / "p1_fingerprinting" / "environment.json",
        repo / "environment.json",
        "environment.json",
    )

    sfs = run_similarity_fingerprint(
        repo,
        scope,
        fingerprint,
        environment,
        output_dir=output_dir / "p1_fingerprinting",
        skip_tools=args.skip_tools,
    )

    # Merge into fingerprint.json
    fp_path = output_dir / "p1_fingerprinting" / "fingerprint.json"
    fp_data = {}
    if fp_path.exists():
        try:
            fp_data = json.loads(fp_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    fp_data["similarityFingerprints"] = [asdict(f) for f in sfs]
    fp_path.parent.mkdir(parents=True, exist_ok=True)
    fp_path.write_text(json.dumps(fp_data, indent=2) + "\n")
    print(json.dumps([asdict(f) for f in sfs], indent=2))


def _cmd_source_level_arch_viz(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.source_level_arch_viz import (
        run_source_level_arch_viz,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    environment = _load_json(
        args.environment,
        fp_dir / "environment.json",
        None,
        "environment.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    existing_viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )

    result = run_source_level_arch_viz(
        repo,
        scope,
        environment,
        fingerprint,
        existing_viz,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    viz_path = fp_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    viz_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_storage_layout_viz(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.storage_layout_viz import (
        run_storage_layout_viz,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    environment = _load_json(
        args.environment,
        fp_dir / "environment.json",
        None,
        "environment.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    existing_viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )

    result = run_storage_layout_viz(
        repo,
        scope,
        environment,
        fingerprint,
        existing_viz,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    viz_path = fp_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    viz_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_bytecode_arch_viz(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.bytecode_arch_viz import (
        run_bytecode_arch_viz,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    existing_viz = _load_json(
        args.visualizations,
        fp_dir / "visualizations.json",
        None,
        "visualizations.json",
    )

    result = run_bytecode_arch_viz(
        repo,
        scope,
        fingerprint,
        existing_viz,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    viz_path = fp_dir / "visualizations.json"
    viz_path.parent.mkdir(parents=True, exist_ok=True)
    viz_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_hardhat_coverage(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.hardhat_coverage import (
        run_hardhat_coverage,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface,
        fp_dir / "attack-surface.json",
        None,
        "attack-surface.json",
    )
    actors = _load_json(
        args.actors,
        fp_dir / "actors.json",
        None,
        "actors.json",
    )

    result = run_hardhat_coverage(
        repo,
        scope,
        fingerprint,
        attack_surface,
        actors,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    # Update attack-surface.json with testCoverage
    from dataclasses import asdict

    as_path = fp_dir / "attack-surface.json"
    as_data = {}
    if as_path.exists():
        try:
            as_data = json.loads(as_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    as_data["testCoverage"] = asdict(result)
    as_path.parent.mkdir(parents=True, exist_ok=True)
    as_path.write_text(json.dumps(as_data, indent=2) + "\n")
    print(json.dumps(asdict(result), indent=2))


def _cmd_forge_coverage(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.forge_coverage import (
        run_forge_coverage,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        fp_dir / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface,
        fp_dir / "attack-surface.json",
        None,
        "attack-surface.json",
    )
    actors = _load_json(
        args.actors,
        fp_dir / "actors.json",
        None,
        "actors.json",
    )

    result = run_forge_coverage(
        repo,
        scope,
        fingerprint,
        attack_surface,
        actors,
        output_dir=fp_dir,
        skip_tools=args.skip_tools,
    )

    # Update attack-surface.json with testCoverage
    from dataclasses import asdict

    as_path = fp_dir / "attack-surface.json"
    as_data = {}
    if as_path.exists():
        try:
            as_data = json.loads(as_path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    as_data["testCoverage"] = asdict(result)
    as_path.parent.mkdir(parents=True, exist_ok=True)
    as_path.write_text(json.dumps(as_data, indent=2) + "\n")
    print(json.dumps(asdict(result), indent=2))


def _cmd_fingerprinting_questions(args: argparse.Namespace) -> None:
    from audit_core.phases.p1_fingerprinting.fingerprinting_questions import (
        run_fingerprinting_questions,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    scope = _load_json(
        args.scope,
        output_dir / "p0_scoping" / "scope.json",
        repo / "scope.json",
        "scope.json",
    )
    fingerprint = _load_json(
        args.fingerprint,
        output_dir / "p1_fingerprinting" / "fingerprint.json",
        None,
        "fingerprint.json",
    )
    actors = _load_json(
        args.actors,
        output_dir / "p1_fingerprinting" / "actors.json",
        None,
        "actors.json",
    )
    value_flow = _load_json(
        args.value_flow,
        output_dir / "p1_fingerprinting" / "value-flow.json",
        None,
        "value-flow.json",
    )

    result = run_fingerprinting_questions(
        repo,
        scope,
        fingerprint,
        actors,
        value_flow,
        output_dir=output_dir / "p1_fingerprinting",
    )

    # Write attack-surface.json
    as_path = output_dir / "p1_fingerprinting" / "attack-surface.json"
    as_path.parent.mkdir(parents=True, exist_ok=True)
    as_path.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


# ────────────────────────── Phase 2 handlers ──────────────────────────

def _cmd_trust_boundaries(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.trust_boundaries import (
        run_trust_boundaries,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_trust_boundaries(
        repo, actors, fingerprint, attack_surface, existing_tm,
        output_dir=tm_dir,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    # Merge into existing
    out = existing_tm.copy()
    out.update(result.to_dict())
    tm_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_boundary_analysis(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.boundary_analysis import (
        run_boundary_analysis,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )

    result = run_boundary_analysis(
        repo, existing_tm, actors, value_flow, attack_surface, existing_tm,
        output_dir=tm_dir,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = existing_tm.copy()
    out.update(result.to_dict())
    tm_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_environment_audit(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.environment_audit import (
        run_environment_audit,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_environment_audit(
        repo, fingerprint, attack_surface, value_flow, actors, scope, existing_tm,
        output_dir=tm_dir,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = existing_tm.copy()
    out.update(result.to_dict())
    tm_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_threat_tooling(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.threat_tooling import (
        run_threat_tooling,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    tm_dir = output_dir / "p2_threat_modeling"

    scope = _load_json(
        args.scope, output_dir / "p0_scoping" / "scope.json", repo / "scope.json", "scope.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_threat_tooling(
        repo, scope, existing_tm,
        output_dir=tm_dir,
        skip_tools=args.skip_tools,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = existing_tm.copy()
    out.update(result.to_dict())
    tm_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_review_planning(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.review_planning import (
        run_review_planning,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_review_planning(
        repo, fingerprint, actors, attack_surface, existing_tm,
        output_dir=tm_dir,
    )

    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = existing_tm.copy()
    out.update(result.to_dict())
    tm_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def _cmd_spec_reconstruction(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        run_spec_reconstruction,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    fingerprint = _load_json(
        args.fingerprint, fp_dir / "fingerprint.json", None, "fingerprint.json",
    )
    value_flow = _load_json(
        args.value_flow, fp_dir / "value-flow.json", None, "value-flow.json",
    )
    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    attack_surface = _load_json(
        args.attack_surface, fp_dir / "attack-surface.json", None, "attack-surface.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    tm_result, inv_result = run_spec_reconstruction(
        repo, fingerprint, value_flow, actors, attack_surface, existing_tm,
        output_dir=tm_dir,
    )

    # Write threat-model.json
    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = existing_tm.copy()
    out.update(tm_result.to_dict())
    tm_path.write_text(json.dumps(out, indent=2) + "\n")

    # Write invariants.json
    inv_path = tm_dir / "invariants.json"
    inv_path.write_text(json.dumps(inv_result.to_dict(), indent=2) + "\n")
    print(json.dumps({"threatModel": tm_result.to_dict(), "invariants": inv_result.to_dict()}, indent=2))


def _cmd_threat_outputs(args: argparse.Namespace) -> None:
    from audit_core.phases.p2_threat_modeling.threat_outputs import (
        run_threat_outputs,
    )

    repo: Path = args.repo.resolve()
    output_dir = (
        args.output_dir.resolve() if args.output_dir else repo / DEFAULT_OUTPUT_DIR
    )
    fp_dir = output_dir / "p1_fingerprinting"
    tm_dir = output_dir / "p2_threat_modeling"

    actors = _load_json(
        args.actors, fp_dir / "actors.json", None, "actors.json",
    )
    existing_tm = _load_json(
        args.threat_model, tm_dir / "threat-model.json", None, "threat-model.json",
    )

    result = run_threat_outputs(
        repo, actors, existing_tm,
        output_dir=tm_dir,
    )

    # Write final threat-model.json
    tm_path = tm_dir / "threat-model.json"
    tm_path.parent.mkdir(parents=True, exist_ok=True)
    out = existing_tm.copy()
    out.update(result.to_dict())
    tm_path.write_text(json.dumps(out, indent=2) + "\n")
    print(json.dumps(result.to_dict(), indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="audit-core",
        description="Web3 security automation framework",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ── init ────────────────────────────────────────────────────────────
    p_init = sub.add_parser(
        "init",
        help="Scaffold audit output directory with blank JSON templates",
    )
    p_init.add_argument(
        "output",
        type=Path,
        nargs="?",
        default=Path(DEFAULT_OUTPUT_DIR),
        help=f"Output directory (default: ./{DEFAULT_OUTPUT_DIR})",
    )
    p_init.add_argument(
        "--force", action="store_true", help="Overwrite existing files"
    )
    p_init.set_defaults(func=_cmd_init)

    # ── 1.1 environment-setup ───────────────────────────────────────────
    p_env = sub.add_parser(
        "environment-setup",
        aliases=["env"],
        help="Phase 1.1 — build, test, coverage → environment.json",
    )
    p_env.add_argument("repo", type=Path, help="Path to the target repository")
    p_env.add_argument("--scope", type=Path, default=None)
    p_env.add_argument("--provenance", type=Path, default=None)
    p_env.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_env.add_argument("--skip-tests", action="store_true")
    p_env.add_argument("--skip-coverage", action="store_true")
    p_env.set_defaults(func=_cmd_environment_setup)

    # ── 1.2.1 surface-scan ──────────────────────────────────────────────
    p_ss = sub.add_parser(
        "surface-scan",
        aliases=["ss"],
        help="Phase 1.2.1 — line counts, ERCs, category → fingerprint.json",
    )
    p_ss.add_argument("repo", type=Path, help="Path to the target repository")
    p_ss.add_argument("--scope", type=Path, default=None)
    p_ss.add_argument("--environment", type=Path, default=None)
    p_ss.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_ss.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (tokei, cloc, slither, sol2uml, forge doc)",
    )
    p_ss.set_defaults(func=_cmd_surface_scan)

    # ── 1.2.2 control-plane-scan ────────────────────────────────────────
    p_cp = sub.add_parser(
        "control-plane-scan",
        aliases=["cp"],
        help="Phase 1.2.2 — actors, access control → actors.json",
    )
    p_cp.add_argument("repo", type=Path, help="Path to the target repository")
    p_cp.add_argument("--scope", type=Path, default=None)
    p_cp.add_argument("--fingerprint", type=Path, default=None)
    p_cp.add_argument("--environment", type=Path, default=None)
    p_cp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_cp.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (slither, surya)",
    )
    p_cp.set_defaults(func=_cmd_control_plane_scan)

    # ── 1.2.3 value-flow-scan ───────────────────────────────────────────
    p_vf = sub.add_parser(
        "value-flow-scan",
        aliases=["vf"],
        help="Phase 1.2.3 — value custody, fees, MEV → value-flow.json",
    )
    p_vf.add_argument("repo", type=Path, help="Path to the target repository")
    p_vf.add_argument("--scope", type=Path, default=None)
    p_vf.add_argument("--fingerprint", type=Path, default=None)
    p_vf.add_argument("--environment", type=Path, default=None)
    p_vf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_vf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (slither call-graph)",
    )
    p_vf.set_defaults(func=_cmd_value_flow_scan)

    # ── 1.2.4 dependency-scan ──────────────────────────────────────────
    p_ds = sub.add_parser(
        "dependency-scan",
        aliases=["ds"],
        help="Phase 1.2.4 — external deps, bug families → fingerprint.json",
    )
    p_ds.add_argument("repo", type=Path, help="Path to the target repository")
    p_ds.add_argument("--scope", type=Path, default=None)
    p_ds.add_argument("--fingerprint", type=Path, default=None)
    p_ds.add_argument("--provenance", type=Path, default=None)
    p_ds.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_ds.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools",
    )
    p_ds.set_defaults(func=_cmd_dependency_scan)

    # ── 1.2.5 test-scan ─────────────────────────────────────────────────
    p_ts = sub.add_parser(
        "test-scan",
        aliases=["ts"],
        help="Phase 1.2.5 — test coverage, adversarial → fingerprint.json",
    )
    p_ts.add_argument("repo", type=Path, help="Path to the target repository")
    p_ts.add_argument("--scope", type=Path, default=None)
    p_ts.add_argument("--fingerprint", type=Path, default=None)
    p_ts.add_argument("--environment", type=Path, default=None)
    p_ts.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_ts.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (forge coverage)",
    )
    p_ts.set_defaults(func=_cmd_test_scan)

    # ── 1.3.1 metadata-fingerprint ──────────────────────────────────────
    p_mf = sub.add_parser(
        "metadata-fingerprint",
        aliases=["mf"],
        help="Phase 1.3.1 — CBOR metadata, Sourcify, artifacts → fingerprint.json",
    )
    p_mf.add_argument("repo", type=Path, help="Path to the target repository")
    p_mf.add_argument("--scope", type=Path, default=None)
    p_mf.add_argument("--environment", type=Path, default=None)
    p_mf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_mf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, curl)",
    )
    p_mf.set_defaults(func=_cmd_metadata_fingerprint)

    # ── 1.3.2 selector-fingerprint ─────────────────────────────────────
    p_sf = sub.add_parser(
        "selector-fingerprint",
        aliases=["sf"],
        help="Phase 1.3.2 — selectors, interfaces → fingerprint.json",
    )
    p_sf.add_argument("repo", type=Path, help="Path to the target repository")
    p_sf.add_argument("--scope", type=Path, default=None)
    p_sf.add_argument("--fingerprint", type=Path, default=None)
    p_sf.add_argument("--environment", type=Path, default=None)
    p_sf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_sf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, curl)",
    )
    p_sf.set_defaults(func=_cmd_selector_fingerprint)

    # ── 1.3.3 abi-fingerprint ──────────────────────────────────────────
    p_af = sub.add_parser(
        "abi-fingerprint",
        aliases=["af"],
        help="Phase 1.3.3 — ABI recovery, mutability, proxy → fingerprint.json",
    )
    p_af.add_argument("repo", type=Path, help="Path to the target repository")
    p_af.add_argument("--scope", type=Path, default=None)
    p_af.add_argument("--fingerprint", type=Path, default=None)
    p_af.add_argument("--environment", type=Path, default=None)
    p_af.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_af.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, evmole, heimdall)",
    )
    p_af.set_defaults(func=_cmd_abi_fingerprint)

    # ── 1.3.4 structural-fingerprint ───────────────────────────────────
    p_rf = sub.add_parser(
        "structural-fingerprint",
        aliases=["rf"],
        help="Phase 1.3.4 — CFG, storage, delegatecalls, classification → fingerprint.json",
    )
    p_rf.add_argument("repo", type=Path, help="Path to the target repository")
    p_rf.add_argument("--scope", type=Path, default=None)
    p_rf.add_argument("--fingerprint", type=Path, default=None)
    p_rf.add_argument("--environment", type=Path, default=None)
    p_rf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_rf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, heimdall, ethpector)",
    )
    p_rf.set_defaults(func=_cmd_structural_fingerprint)

    # ── 1.3.5 similarity-fingerprint ───────────────────────────────────
    p_cf = sub.add_parser(
        "similarity-fingerprint",
        aliases=["cf"],
        help="Phase 1.3.5 — Similarity & clone detection → fingerprint.json",
    )
    p_cf.add_argument("repo", type=Path, help="Path to the target repository")
    p_cf.add_argument("--scope", type=Path, default=None)
    p_cf.add_argument("--fingerprint", type=Path, default=None)
    p_cf.add_argument("--environment", type=Path, default=None)
    p_cf.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_cf.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (cast, slither-simil, curl)",
    )
    p_cf.set_defaults(func=_cmd_similarity_fingerprint)

    # ── 1.4 fingerprinting-questions ────────────────────────────────────
    p_fq = sub.add_parser(
        "fingerprinting-questions",
        aliases=["fq"],
        help="Phase 1.4 — 20 fingerprinting questions → attack-surface.json",
    )
    p_fq.add_argument("repo", type=Path, help="Path to the target repository")
    p_fq.add_argument("--scope", type=Path, default=None)
    p_fq.add_argument("--fingerprint", type=Path, default=None)
    p_fq.add_argument("--actors", type=Path, default=None)
    p_fq.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_fq.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_fq.set_defaults(func=_cmd_fingerprinting_questions)

    # ── 1.5.1 forge-coverage ───────────────────────────────────────────
    p_fc = sub.add_parser(
        "forge-coverage",
        aliases=["fc"],
        help="Phase 1.5.1 — forge coverage analysis → attack-surface.json",
    )
    p_fc.add_argument("repo", type=Path, help="Path to the target repository")
    p_fc.add_argument("--scope", type=Path, default=None)
    p_fc.add_argument("--fingerprint", type=Path, default=None)
    p_fc.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_fc.add_argument("--actors", type=Path, default=None)
    p_fc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_fc.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (forge)",
    )
    p_fc.set_defaults(func=_cmd_forge_coverage)

    # ── 1.5.2 hardhat-coverage ─────────────────────────────────────────
    p_hc = sub.add_parser(
        "hardhat-coverage",
        aliases=["hc"],
        help="Phase 1.5.2 — hardhat coverage analysis → attack-surface.json",
    )
    p_hc.add_argument("repo", type=Path, help="Path to the target repository")
    p_hc.add_argument("--scope", type=Path, default=None)
    p_hc.add_argument("--fingerprint", type=Path, default=None)
    p_hc.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_hc.add_argument("--actors", type=Path, default=None)
    p_hc.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_hc.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (npx)",
    )
    p_hc.set_defaults(func=_cmd_hardhat_coverage)

    # ── 1.7.1 source-level-arch-viz ────────────────────────────────────
    p_slv = sub.add_parser(
        "source-level-viz",
        aliases=["slv"],
        help="Phase 1.7.1 — source-level architecture visualization → visualizations.json",
    )
    p_slv.add_argument("repo", type=Path, help="Path to the target repository")
    p_slv.add_argument("--scope", type=Path, default=None)
    p_slv.add_argument("--environment", type=Path, default=None)
    p_slv.add_argument("--fingerprint", type=Path, default=None)
    p_slv.add_argument("--visualizations", type=Path, default=None)
    p_slv.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_slv.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (sol2uml, surya, slither, solgraph, sol2seq)",
    )
    p_slv.set_defaults(func=_cmd_source_level_arch_viz)

    # ── 1.7.2 storage-layout-viz ───────────────────────────────────────
    p_stv = sub.add_parser(
        "storage-layout-viz",
        aliases=["stv"],
        help="Phase 1.7.2 — storage layout visualization → visualizations.json",
    )
    p_stv.add_argument("repo", type=Path, help="Path to the target repository")
    p_stv.add_argument("--scope", type=Path, default=None)
    p_stv.add_argument("--environment", type=Path, default=None)
    p_stv.add_argument("--fingerprint", type=Path, default=None)
    p_stv.add_argument("--visualizations", type=Path, default=None)
    p_stv.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_stv.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (sol2uml, hardhat, slither, oz-upgrades)",
    )
    p_stv.set_defaults(func=_cmd_storage_layout_viz)

    # ── 1.7.3 bytecode-arch-viz ────────────────────────────────────────
    p_bav = sub.add_parser(
        "bytecode-arch-viz",
        aliases=["bav"],
        help="Phase 1.7.3 — bytecode-side architecture visualization → visualizations.json",
    )
    p_bav.add_argument("repo", type=Path, help="Path to the target repository")
    p_bav.add_argument("--scope", type=Path, default=None)
    p_bav.add_argument("--fingerprint", type=Path, default=None)
    p_bav.add_argument("--visualizations", type=Path, default=None)
    p_bav.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_bav.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (evm-cfg-builder, ethersolve, ghidra-evm, ethersplay)",
    )
    p_bav.set_defaults(func=_cmd_bytecode_arch_viz)

    # ── 2.1.1 trust-boundaries ─────────────────────────────────────────
    p_tb = sub.add_parser(
        "trust-boundaries",
        aliases=["tb"],
        help="Phase 2.1.1 — identify trust boundaries → threat-model.json",
    )
    p_tb.add_argument("repo", type=Path, help="Path to the target repository")
    p_tb.add_argument("--scope", type=Path, default=None)
    p_tb.add_argument("--fingerprint", type=Path, default=None)
    p_tb.add_argument("--actors", type=Path, default=None)
    p_tb.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_tb.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_tb.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_tb.set_defaults(func=_cmd_trust_boundaries)

    # ── 2.1.2 boundary-analysis ────────────────────────────────────────
    p_ba = sub.add_parser(
        "boundary-analysis",
        aliases=["ba"],
        help="Phase 2.1.2 — boundary analysis → threat-model.json",
    )
    p_ba.add_argument("repo", type=Path, help="Path to the target repository")
    p_ba.add_argument("--actors", type=Path, default=None)
    p_ba.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ba.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ba.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ba.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_ba.set_defaults(func=_cmd_boundary_analysis)

    # ── 2.1.3 environment-audit ────────────────────────────────────────
    p_ea = sub.add_parser(
        "environment-audit",
        aliases=["ea"],
        help="Phase 2.1.3 — environment and assumption audit → threat-model.json",
    )
    p_ea.add_argument("repo", type=Path, help="Path to the target repository")
    p_ea.add_argument("--scope", type=Path, default=None)
    p_ea.add_argument("--fingerprint", type=Path, default=None)
    p_ea.add_argument("--actors", type=Path, default=None)
    p_ea.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_ea.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_ea.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_ea.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_ea.set_defaults(func=_cmd_environment_audit)

    # ── 2.1.4 threat-tooling ──────────────────────────────────────────
    p_tt = sub.add_parser(
        "threat-tooling",
        aliases=["tt"],
        help="Phase 2.1.4 — run threat modeling tools → threat-model.json",
    )
    p_tt.add_argument("repo", type=Path, help="Path to the target repository")
    p_tt.add_argument("--scope", type=Path, default=None)
    p_tt.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_tt.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_tt.add_argument(
        "--skip-tools", action="store_true",
        help="Skip external tools (threagile, pytm, threatspec, scribble, echidna, certoraRun, forge)",
    )
    p_tt.set_defaults(func=_cmd_threat_tooling)

    # ── 2.2 review-planning ───────────────────────────────────────────
    p_rp = sub.add_parser(
        "review-planning",
        aliases=["rp"],
        help="Phase 2.2 — review planning and prioritization → threat-model.json",
    )
    p_rp.add_argument("repo", type=Path, help="Path to the target repository")
    p_rp.add_argument("--fingerprint", type=Path, default=None)
    p_rp.add_argument("--actors", type=Path, default=None)
    p_rp.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_rp.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_rp.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_rp.set_defaults(func=_cmd_review_planning)

    # ── 2.3 spec-reconstruction ───────────────────────────────────────
    p_sr = sub.add_parser(
        "spec-reconstruction",
        aliases=["sr"],
        help="Phase 2.3 — spec reconstruction → threat-model.json + invariants.json",
    )
    p_sr.add_argument("repo", type=Path, help="Path to the target repository")
    p_sr.add_argument("--fingerprint", type=Path, default=None)
    p_sr.add_argument("--actors", type=Path, default=None)
    p_sr.add_argument("--value-flow", type=Path, default=None, dest="value_flow")
    p_sr.add_argument("--attack-surface", type=Path, default=None, dest="attack_surface")
    p_sr.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_sr.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_sr.set_defaults(func=_cmd_spec_reconstruction)

    # ── 2.4 threat-outputs ────────────────────────────────────────────
    p_to = sub.add_parser(
        "threat-outputs",
        aliases=["to"],
        help="Phase 2.4 — aggregate threat model outputs → threat-model.json",
    )
    p_to.add_argument("repo", type=Path, help="Path to the target repository")
    p_to.add_argument("--actors", type=Path, default=None)
    p_to.add_argument("--threat-model", type=Path, default=None, dest="threat_model")
    p_to.add_argument(
        "--output-dir", type=Path, default=None,
        help=f"Audit output directory (default: <repo>/{DEFAULT_OUTPUT_DIR})",
    )
    p_to.set_defaults(func=_cmd_threat_outputs)

    args = parser.parse_args()
    args.func(args)
