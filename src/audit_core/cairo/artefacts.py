"""Cairo artefact templates and output scaffolding."""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

CAIRO_DIR = "cairo"
ARTEFACTS = (
    "scope.json",
    "fingerprint.json",
    "findings.json",
    "threat-model.json",
    "exploit-prep.json",
    "cairo-prover.json",
)


def templates_root() -> Path:
    ref = resources.files("audit_core.cairo") / "templates"
    return Path(str(ref))


def init_cairo_output(output_dir: Path, *, force: bool = False) -> Path:
    cairo_out = (output_dir / CAIRO_DIR).resolve()
    cairo_out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()
    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = cairo_out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)
    return cairo_out
