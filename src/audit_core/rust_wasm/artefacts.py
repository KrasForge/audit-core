"""rust_wasm artefact templates and output scaffolding.

Mirrors :mod:`audit_core.solana.artefacts` for the seamed rust_wasm subtree: the
pack ships blank JSON templates that define the canonical shape of each artefact,
and ``init_rust_wasm_output`` copies them into a run's output directory. Keeping
the templates here (not in the shared ``json/`` phase tree) preserves the seam
between the EVM phases and the pack.
"""

from __future__ import annotations

import shutil
from importlib import resources
from pathlib import Path

# Output subdirectory the pack writes into, relative to an audit output root.
RUST_WASM_DIR = "rust_wasm"

# Artefact file names, in pipeline order.
ARTEFACTS = (
    "fingerprint.json",
    "build.json",
    "cargo-audit.json",
    "findings.json",
    "threat-model.json",
    "exploit-prep.json",
    "kani.json",
)


def templates_root() -> Path:
    """Resolve the packaged templates directory."""
    ref = resources.files("audit_core.rust_wasm") / "templates"
    return Path(str(ref))


def init_rust_wasm_output(output_dir: Path, *, force: bool = False) -> Path:
    """Create ``<output_dir>/rust_wasm`` and populate it with blank templates.

    Returns the resolved rust_wasm output directory.
    """
    rust_wasm_out = (output_dir / RUST_WASM_DIR).resolve()
    rust_wasm_out.mkdir(parents=True, exist_ok=True)
    templates = templates_root()

    for name in ARTEFACTS:
        src = templates / name
        if not src.is_file():
            continue
        dest = rust_wasm_out / name
        if dest.exists() and not force:
            continue
        shutil.copy2(src, dest)

    return rust_wasm_out
