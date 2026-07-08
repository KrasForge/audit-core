"""Scaffold the audit output directory with blank JSON templates."""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

from audit_core.runner import log

PHASE = "init"

PHASE_DIRS = [
    "p0_scoping",
    "p1_fingerprinting",
    "p2_threat_modeling",
    "p3_automated_triage",
    "p4_manual_review",
    "p5_dynamic_analysis",
    "p6_exploit_development",
    "p7_severity_triage",
    "p8_reporting",
    "p9_remediation",
    "p10_monitoring",
]


def _templates_root() -> Path:
    """Resolve the json/ templates directory shipped with the package."""
    ref = resources.files("audit_core") / "json"
    # resources.files returns a Traversable; for on-disk installs it's a Path
    return Path(str(ref))


def init_output(output_dir: Path, *, force: bool = False) -> Path:
    """
    Create the audit output directory tree and populate it with blank templates.

    Returns the resolved output_dir path.
    """
    output_dir = output_dir.resolve()
    templates = _templates_root()

    for phase in PHASE_DIRS:
        phase_out = output_dir / phase
        phase_out.mkdir(parents=True, exist_ok=True)

        phase_templates = templates / phase
        if not phase_templates.is_dir():
            continue

        for tmpl in sorted(phase_templates.iterdir()):
            if tmpl.suffix != ".json":
                continue
            dest = phase_out / tmpl.name
            if dest.exists() and not force:
                log(PHASE, f"skip (exists): {dest.relative_to(output_dir)}")
                continue
            shutil.copy2(tmpl, dest)
            log(PHASE, f"created: {dest.relative_to(output_dir)}")

    log(PHASE, f"output directory ready: {output_dir}")
    return output_dir
