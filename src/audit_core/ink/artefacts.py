"""ink! artefact templates and output scaffolding."""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

INK_DIR = "ink"
ARTEFACTS = (
    "scope.json",
    "fingerprint.json",
    "findings.json",
    "threat-model.json",
    "exploit-prep.json",
    "kani.json",
)


def templates_root() -> Path:
    ref = resources.files("audit_core.ink") / "templates"
    return Path(str(ref))


def init_ink_output(output_dir: Path, *, force: bool = False) -> Path:
    ink_out = (output_dir / INK_DIR).resolve()
    ink_out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()
    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = ink_out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)
    return ink_out
