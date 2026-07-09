"""Move artefact templates and output scaffolding.

Mirrors :mod:`audit_core.init` for the seamed Move subtree: blank JSON templates
define the canonical shape of each Move artefact, and ``init_move_output`` copies
them into a run's output directory under ``move/``.
"""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

MOVE_DIR = "move"
ARTEFACTS = (
    "scope.json",
    "fingerprint.json",
    "findings.json",
    "threat-model.json",
    "move-prover.json",
    "exploit-prep.json",
)


def templates_root() -> Path:
    ref = resources.files("audit_core.move_lang") / "templates"
    return Path(str(ref))


def init_move_output(output_dir: Path, *, force: bool = False) -> Path:
    move_out = (output_dir / MOVE_DIR).resolve()
    move_out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()
    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = move_out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)
    return move_out
