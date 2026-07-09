"""Solana artefact templates and output scaffolding.

Mirrors :mod:`audit_core.init` for the seamed Solana subtree: the pack ships
blank JSON templates that define the canonical shape of each Solana artefact,
and ``init_solana_output`` copies them into a run's output directory. Keeping
the templates here (not in the shared ``json/`` phase tree) preserves the seam
between the EVM phases and the pack.
"""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

# Output subdirectory the pack writes into, relative to an audit output root.
SOLANA_DIR = "solana"

# Artefact file names, in pipeline order.
ARTEFACTS = (
    "scope.json",
    "fingerprint.json",
    "threat-model.json",
    "findings.json",
    "exploit-prep.json",
    "kani.json",
)


def templates_root() -> Path:
    """Resolve the packaged templates directory."""
    ref = resources.files("audit_core.solana") / "templates"
    return Path(str(ref))


def init_solana_output(output_dir: Path, *, force: bool = False) -> Path:
    """Create ``<output_dir>/solana`` and populate it with blank templates.

    Returns the resolved solana output directory.
    """
    solana_out = (output_dir / SOLANA_DIR).resolve()
    solana_out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()

    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = solana_out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)

    return solana_out
