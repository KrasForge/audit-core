"""CosmWasm artefact templates and output scaffolding."""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

COSMWASM_DIR = "cosmwasm"
ARTEFACTS = (
    "scope.json",
    "fingerprint.json",
    "findings.json",
    "threat-model.json",
    "exploit-prep.json",
    "kani.json",
)


def templates_root() -> Path:
    ref = resources.files("audit_core.cosmwasm") / "templates"
    return Path(str(ref))


def init_cosmwasm_output(output_dir: Path, *, force: bool = False) -> Path:
    out = (output_dir / COSMWASM_DIR).resolve()
    out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()
    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)
    return out
