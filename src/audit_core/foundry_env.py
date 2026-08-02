"""What the target's Foundry environment can actually compile.

Every phase that *generates* Solidity — p5's invariant suite, p6's PoC
scaffolds, the incentive/differential harnesses — has to answer the same two
questions before it writes a line: which pragma will share a compilation unit
with the target, and will ``forge-std/Test.sol`` resolve. Each phase answered
them separately, and each got them wrong in its own way:

* p6 answered both, correctly (``harness-always-built``).
* p5's ``invariant_suite`` answered neither. It hardcoded
  ``import "forge-std/Test.sol"`` at three sites, so on a pre-0.8 target — where
  forge-std cannot compile at all — it encoded a full suite and then deleted it:
  ``{"status": "compile-failed", "encoded": 24, "files": 0}``. Twenty-four real
  properties, one import away from shipping.
* ``incentive_sim`` and ``differential_harness`` wrote ``^0.8.0`` into a 0.6.12
  test tree and left it there, breaking *every other* tool's build.

So the answers live here once, and the generators import them. The rule the
callers must hold to is the reason this module exists: **a generator that cannot
express itself against the target reports a reason, it does not report zero.**
"""

from __future__ import annotations

import re
from pathlib import Path

#: Used when the target declares no pragma anywhere. Modern-Solidity default,
#: because a target with no ``.sol`` at all is not a Solidity engagement.
DEFAULT_PRAGMA = "^0.8.0"

PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")

#: Where a Solidity project keeps sources, most conventional first.
SRC_DIRS: tuple[str, ...] = ("contracts", "src", "lib", ".")

#: Cap on how many sources to sniff for a pragma. A target's files agree on
#: their pragma in practice, and rglob over a vendored tree is not free.
_PRAGMA_SCAN_LIMIT = 200


def compatible_pragma(source_text: str) -> str:
    """The pragma constraint *source_text* declares, or :data:`DEFAULT_PRAGMA`.

    Adopting the target's own constraint is what lets a generated file share a
    compilation unit with it. Hardcoding ``^0.8.13`` gave an empty version
    constraint against a target pinned below that (``pragma solidity 0.8.10;``,
    the Aave/Uniswap-style exact pin) — "Source file requires different compiler
    version" — and the campaign never ran on any pre-0.8.13 target. (#2298)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import _blank_sol

    m = PRAGMA_RE.search(_blank_sol(source_text or ""))
    if not m:
        return DEFAULT_PRAGMA
    declared = " ".join(m.group(1).split())
    return declared or DEFAULT_PRAGMA


def target_pragma(repo: Path | None) -> str:
    """A pragma a generated harness can share a compilation unit with *repo*.

    Reads a representative source from the target and adopts its declared
    constraint. Degrades to :data:`DEFAULT_PRAGMA` when nothing declares one.
    """
    if not repo:
        return DEFAULT_PRAGMA
    for sub in SRC_DIRS:
        base = repo / sub if sub != "." else repo
        if not base.is_dir():
            continue
        for sol in sorted(base.rglob("*.sol"))[:_PRAGMA_SCAN_LIMIT]:
            try:
                text = sol.read_text(errors="ignore")
            except OSError:
                continue
            if PRAGMA_RE.search(text):
                return compatible_pragma(text)
    return DEFAULT_PRAGMA


def forge_std_available(repo: Path | None) -> bool:
    """True when ``forge-std/Test.sol`` will resolve for *repo*.

    Either vendored under ``lib/forge-std`` or declared via a ``forge-std``
    remapping. When it won't, a generator must inline its own cheatcode and
    assertion surface instead of importing one — many audit snapshots ship no
    forge-std, and every pre-0.8 target *cannot* ship one, because forge-std
    itself requires ``^0.8``.
    """
    if not repo:
        return False
    if (repo / "lib" / "forge-std" / "src" / "Test.sol").is_file():
        return True
    for name in ("remappings.txt", "foundry.toml"):
        cfg = repo / name
        if cfg.is_file():
            try:
                if "forge-std" in cfg.read_text(errors="ignore"):
                    return True
            except OSError:
                pass
    return False


def can_import_forge_std(repo: Path | None, pragma: str = "") -> bool:
    """Whether a generated file may ``import "forge-std/Test.sol"``.

    Two independent conditions, and both must hold. forge-std has to *resolve*
    (:func:`forge_std_available`), and the pragma the generated file will carry
    has to be one forge-std can compile under — it requires ``>=0.8``, so a repo
    that inherited a ``forge-std`` remapping from a template while its sources
    pin 0.6.12 passes the first test and fails the second.

    The pragma half is :func:`~audit_core.phases.p5_dynamic_analysis.harness_shim.needs_shim`,
    which already encodes the conservative reading of an open-ended constraint;
    it is not reimplemented here.
    """
    from audit_core.phases.p5_dynamic_analysis.harness_shim import needs_shim

    if not forge_std_available(repo):
        return False
    return not needs_shim(pragma or target_pragma(repo))
