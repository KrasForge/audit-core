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

    Delegates to p5's ``_compatible_pragma`` rather than restating it: that is
    the reader every generated harness has always used, and a second
    implementation here would be the exact duplication this module exists to
    remove.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _compatible_pragma,
    )

    return _compatible_pragma(source_text)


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


def emission_blocker(repo: Path | None, pragma: str, what: str = "harness") -> str:
    """Why a generated ``.sol`` that CANNOT use the pre-0.8 shim must not be
    written into *repo*, or ``""``.

    The one question every in-target generator has to answer before it writes:
    can the file it is about to emit share a compilation unit with the target.
    It lands in the target's own Foundry test tree and ``forge build`` is
    all-or-nothing, so a single file that cannot compile takes down the whole
    repository — the target's own suite, the p5 property suite, every
    hand-written PoC.

    This is the third time the shape has been fixed here. ``scenario_seeds``
    emitted ``forge-std/Test.sol`` into a ``^0.6.0`` tree (#3697);
    ``two_instance_harness`` did the same under a hardcoded ``^0.8.19``
    (#3712); ``invariant_suite`` wrote five files at the literal default
    ``^0.8.0`` because nothing ever resolved the target's pragma (#3728).

    **Deliberately only the pragma question, not forge-std resolution.** The
    pragma is *provable*: it is read off the target's own sources, and forge-std
    requires ``>=0.8``, so a pre-0.8 target admits neither forge-std nor a
    ``^0.8.x`` harness, full stop. Whether ``forge-std/Test.sol`` *resolves*, by
    contrast, is only answerable by a heuristic here — :func:`forge_std_available`
    greps for ``lib/forge-std`` and remappings and cannot see a ``libs`` path or
    a parent workspace. A generator that owns a compile check (``verify_build``)
    should let the compiler answer that, because blocking on a wrong guess
    silently disables the lane, which is worse than the breakage it prevents.

    Most generators are NOT blocked by this: below 0.8 they emit
    :mod:`harness_shim`'s stand-in beside the harness and import that. Call this
    only when that fallback does not exist — halmos, whose ``SymTest`` requires
    ``>=0.8`` itself, is the case it was written for.
    """
    from audit_core.phases.p5_dynamic_analysis.harness_shim import needs_shim

    if needs_shim(pragma):
        return (
            f"the target's pragma ({pragma}) predates 0.8 and this {what} has no "
            f"pre-0.8 form, so no pragma makes it compile against the target"
        )
    return ""
