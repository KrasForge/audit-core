"""Architecture attribution for the external-tool pre-flight (#3328).

``scripts/install-audit-toolchains.sh`` had no ``uname`` anywhere and hardcoded
``echidna-linux-x86_64.tar.gz``.  On an aarch64 host (Hetzner CAX, Oracle Ampere,
AWS Graviton) that either 404s or lands a binary that cannot ``exec`` — and
because every wrapper no-ops with a ``skippedReason`` when its binary is absent,
nothing failed.  The run just produced a *quietly weaker audit*: ``scan_all``
still returned, p5 still emitted results, and Echidna simply never ran.

A bare ✗ in ``audit-core tools`` cannot be acted on, because it conflates three
different worlds: the tool was never requested, the install was attempted and
failed, or this architecture has no build at all.  This module carries the third
one.

**The attribution is observed, never asserted.**  Nothing here hardcodes "tool X
has no ARM release" — that is a claim about someone else's release pipeline that
goes stale the moment they add one (Echidna is exactly that case: it publishes an
``aarch64-linux`` asset today, so a static "no ARM build" registry entry would
have been wrong on the day it was written).  Instead the installer *probes* the
arch-specific asset URLs and records what it observed, and this module reads that
record back.  A tool the installer never touched has no record and stays a plain
✗, which is the honest answer.

A record is only believed when its ``platform`` matches the platform the report
is running on: a record left behind by an x86_64 run must never label an aarch64
host's gaps, and vice versa.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

#: Statuses ``install-audit-toolchains.sh`` writes.  ``no-build-for-arch`` is the
#: one this module exists for: github answered, and *every* asset name built for
#: this machine's architecture was absent.
STATUS_PRESENT = "present"
STATUS_INSTALLED = "installed"
STATUS_FAILED = "failed"
STATUS_SKIPPED = "skipped"
STATUS_NO_BUILD_FOR_ARCH = "no-build-for-arch"

#: Where the installer drops its record.  ``AUDIT_CORE_TOOLCHAIN_REPORT`` wins so
#: a test (or a shared runner) can point both halves at the same scratch file.
_ENV_OVERRIDE = "AUDIT_CORE_TOOLCHAIN_REPORT"
_RECORD_RELPATH = ("audit-core", "toolchain-install.json")


@dataclass(frozen=True, slots=True)
class InstallOutcome:
    """What the installer observed for one binary, on one platform."""

    binary: str
    status: str
    reason: str = ""
    platform: str = ""

    @property
    def arch_attributable(self) -> bool:
        """Whether this outcome explains the gap *by architecture*.

        This is what separates "absent" from "absent because this architecture
        has no build" in the ✓/✗ table.
        """
        return self.status == STATUS_NO_BUILD_FOR_ARCH


def normalise_machine(machine: str) -> str:
    """Canonical machine name for ``uname -m`` spellings of the same hardware.

    ``arm64`` (Darwin, and some Linux distros) and ``aarch64`` (most Linux) are
    the same silicon; ``amd64`` and ``x86_64`` likewise.  Left alone otherwise —
    inventing a canonical name for hardware this repo has never seen would make
    the key lie rather than degrade.
    """
    m = (machine or "").strip().lower()
    if m in ("x86_64", "amd64", "x64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    return m or "unknown"


def normalise_system(system: str) -> str:
    """Canonical OS name for ``uname -s`` output (``Linux`` -> ``linux``)."""
    return (system or "").strip().lower() or "unknown"


def platform_key(system: str, machine: str) -> str:
    """``"linux-aarch64"`` — the key a release asset is published against.

    OS *and* machine, because the gap is per pair: Echidna ships a
    ``darwin-arm64`` build and shipping one says nothing about ``linux-aarch64``.
    """
    return f"{normalise_system(system)}-{normalise_machine(machine)}"


def current_platform() -> str:
    """This host's platform key.  Shell: reads ``platform.uname``."""
    import platform as _platform

    return platform_key(_platform.system(), _platform.machine())


def install_record_path() -> Path:
    """Where to look for the installer's record.  Shell: reads the environment."""
    override = os.environ.get(_ENV_OVERRIDE)
    if override:
        return Path(override)
    state = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(state).joinpath(*_RECORD_RELPATH)


def parse_install_record(raw: object, *, platform: str) -> dict[str, InstallOutcome]:
    """Pure core: the installer's JSON in, ``{binary: InstallOutcome}`` out.

    Everything malformed is dropped rather than raised on.  This feeds the
    Phase-0 pre-flight, and a hand-edited or truncated record must degrade to
    "no attribution" — taking the ✓/✗ table down because a cache file is bad
    would be a far worse trade than losing one reason string.

    Rows whose ``platform`` is not *platform* are dropped: a record written by an
    x86_64 run says nothing about an aarch64 host, and believing it would
    manufacture exactly the wrong reason.
    """
    rows = raw.get("tools") if isinstance(raw, dict) else raw
    if not isinstance(rows, list):
        return {}
    out: dict[str, InstallOutcome] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        binary = row.get("binary")
        status = row.get("status")
        if not isinstance(binary, str) or not binary:
            continue
        if not isinstance(status, str) or not status:
            continue
        row_platform = row.get("platform")
        if not isinstance(row_platform, str) or row_platform != platform:
            continue
        reason = row.get("reason")
        out[binary] = InstallOutcome(
            binary=binary,
            status=status,
            reason=reason if isinstance(reason, str) else "",
            platform=row_platform,
        )
    return out


def load_install_outcomes(
    path: Path | None = None, *, platform: str | None = None,
) -> dict[str, InstallOutcome]:
    """Shell: read + parse the installer's record, or ``{}`` when there is none.

    Never raises.  An absent record is the normal case (the installer has not
    been run), not a failure.
    """
    record = path if path is not None else install_record_path()
    plat = platform if platform is not None else current_platform()
    try:
        raw = json.loads(record.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return {}
    return parse_install_record(raw, platform=plat)
