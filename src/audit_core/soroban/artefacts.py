"""Soroban artefact templates and output scaffolding.

Mirrors :mod:`audit_core.solana.artefacts` for the seamed Soroban subtree: the
pack ships blank JSON templates that define the canonical shape of each Soroban
artefact, and ``init_soroban_output`` copies them into a run's output directory.
Keeping the templates here (not in the shared ``json/`` phase tree) preserves
the seam between the EVM phases and the pack.
"""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

# Output subdirectory the pack writes into, relative to an audit output root.
SOROBAN_DIR = "soroban"

# Artefact file names, in pipeline order.
ARTEFACTS = (
    "scope.json",
    "fingerprint.json",
    "build.json",
    "cargo-audit.json",
    "threat-model.json",
    "findings.json",
    "exploit-prep.json",
    "kani.json",
)


def templates_root() -> Path:
    """Resolve the packaged templates directory."""
    ref = resources.files("audit_core.soroban") / "templates"
    return Path(str(ref))


def init_soroban_output(output_dir: Path, *, force: bool = False) -> Path:
    """Create ``<output_dir>/soroban`` and populate it with blank templates.

    Returns the resolved soroban output directory.
    """
    soroban_out = (output_dir / SOROBAN_DIR).resolve()
    soroban_out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()

    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = soroban_out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)

    return soroban_out
