"""Where an audit's artifacts live. (#3509)

The default used to be ``<repo>/audit-output/``, inside the target's own working
tree, and every producer that walks the repo for sources therefore walked its own
output. On one target, three of the six state machines
``state_machine_analysis`` produced were attributed to

    audit-output/p1_fingerprinting/visualizations/flattened/…Swivel.flat.sol

a file audit-core had written itself, one phase earlier. p1's output had become
p2's input by accident. The consequences were all visible in the artifact:

- Every machine was **double-counted** — once from the real source, once from a
  flattened copy of the same code.
- The flattened ones were attributed to the **wrong contract**, labelled with
  the first contract in the flattened file, so a reader got Swivel's lifecycle
  under a token's name.
- The set grows with every phase that writes a flattened or generated artifact,
  so the problem compounds as the pipeline proceeds.

Individual producers can (and do) exclude the output directory by name, but that
is a filter each of ~260 tools has to remember to apply, and the ones that
forget fail silently. Putting the tree outside the repo removes the class:
a walk of the target can no longer reach audit-core's own output, whatever the
walker does.

**Where it goes.** A sibling of the repo named ``<repo>-audit-output``. Sibling
rather than a shared cache root so the artifacts stay next to the thing they are
about, survive a ``git clean`` of the target, and remain trivially discoverable;
named after the repo so two audits running side by side cannot collide.

An explicit ``--output-dir`` / ``output_dir=`` argument still wins, and so does
``output-dir`` in ``.audit-core.toml``. This only changes the default, and an
existing in-repo ``audit-output/`` is still honoured when it holds a run — an
audit in progress does not move under its operator.
"""

from __future__ import annotations

from pathlib import Path

__all__ = ["DEFAULT_OUTPUT_DIR", "default_output_dir", "legacy_output_dir"]

#: The directory NAME, kept for an explicit relative ``--output-dir`` and for the
#: help text. It is no longer joined onto the repo to build the default.
DEFAULT_OUTPUT_DIR = "audit-output"

#: Suffix appended to the repo's own directory name for the sibling tree.
_SIBLING_SUFFIX = "-audit-output"


def legacy_output_dir(repo: Path | str) -> Path:
    """The old in-repo location, ``<repo>/audit-output``."""
    return Path(repo) / DEFAULT_OUTPUT_DIR


def default_output_dir(repo: Path | str) -> Path:
    """The audit-output root for *repo* when the caller named none. (#3509)

    ``<repo>-audit-output``, beside the repo rather than inside it, so no
    producer that walks the target can reach audit-core's own artifacts.

    An in-repo ``audit-output/`` that already holds a run keeps being used: a
    run in progress must not silently relocate, and its artifacts cross-reference
    each other by path. Only a fresh audit gets the new location.
    """
    path = Path(repo)
    legacy = legacy_output_dir(path)
    if _holds_a_run(legacy):
        return legacy
    name = path.name or "target"
    return path.parent / f"{name}{_SIBLING_SUFFIX}"


def _holds_a_run(candidate: Path) -> bool:
    """Whether *candidate* is an audit-output tree with something in it.

    An empty directory does not count: ``init`` creates the phase skeleton, but
    a bare ``audit-output/`` left behind by a tool that only ran ``mkdir`` is not
    a run to preserve. Any file under it is.
    """
    try:
        if not candidate.is_dir():
            return False
        return any(p.is_file() for p in candidate.rglob("*"))
    except OSError:
        return False
