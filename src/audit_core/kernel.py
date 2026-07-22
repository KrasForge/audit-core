"""Optional native analysis kernel — the ``audit-core-kernel`` seam (#2053).

The Rust ``audit-core-kernel`` crate (``kernel/``) compiles, via **PyO3** +
**maturin**, to an extension module importable as ``audit_core._kernel``. It is
an *optional precision accelerator*: later work migrates one analysis at a time
behind this shim — a real Solidity/Yul AST (#2054), fact extraction for the
Datalog layer (#2055), incremental diff-review (#2057).

This module is the **single seam** every such child plugs into. It imports the
native extension if it was built and installed, and otherwise routes to the
existing pure-Python regex / ``_solparse`` path, so a machine without the
compiled wheel keeps working unchanged. The framework's contract is *"fall back
with a reason, never crash"*: a native extension that fails to import degrades
here, it does not error.

``doctor`` / ``tools_report`` surface the kernel's presence (native vs fallback)
the same way they report the external binaries — see :func:`kernel_info`.
"""

from __future__ import annotations

from collections.abc import Sequence

try:  # The native extension is optional; absence is normal, not an error.
    import audit_core._kernel as _kernel  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - only the fallback path runs in CI
    _kernel = None  # type: ignore[assignment]

NATIVE = "native"
FALLBACK = "fallback"


def is_available() -> bool:
    """``True`` when the compiled native kernel was importable."""
    return _kernel is not None


def backend() -> str:
    """``"native"`` when the accelerator is present, else ``"fallback"``."""
    return NATIVE if is_available() else FALLBACK


def version() -> str | None:
    """The native kernel's version string, or ``None`` on the fallback path."""
    if _kernel is None:
        return None
    try:  # pragma: no cover - native path not built in CI
        return str(_kernel.version())
    except Exception:  # pragma: no cover
        return None


def kernel_info() -> dict:
    """Presence report for ``doctor`` / ``tools_report``, mirroring a binary probe.

    ``{"available": bool, "backend": "native"|"fallback", "version": str|None}``.
    """
    return {"available": is_available(), "backend": backend(), "version": version()}


def strip_noncode(src: str, *, strings: bool = True) -> str:
    """Blank comments/strings — native when available, else the pure-Python core.

    The reference seam: identical semantics on both paths (length- and
    newline-preserving), so a caller can adopt the accelerator transparently.
    ``strings=False`` keeps string literals intact.
    """
    if _kernel is not None:
        try:  # pragma: no cover - native path not built in CI
            return str(_kernel.strip_noncode(src, strings))
        except Exception:  # pragma: no cover
            pass
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode as _fallback

    return _fallback(src, strings=strings)


def redact_for_output(src: str, secrets: Sequence[str] = ()) -> str:
    """Scrub each secret substring from *src*, returning redaction-checked text.

    On the native path the value crosses the kernel's ``Redacted`` typestate seam
    (#2060) — it provably passed the redaction guard, so the kernel cannot hand
    un-scrubbed bytes to an outward writer. The pure-Python fallback runs an
    identical scrub-then-guard, per the shim's degrade-never-crash contract. This
    is the kernel counterpart to :func:`audit_core.redact.redact`; pass the concrete
    secret strings (RPC URLs, keys, mnemonics) resolved from the artifacts.
    """
    secret_list = [s for s in secrets if s]
    if _kernel is not None:
        try:  # pragma: no cover - native path not built in CI
            return str(_kernel.redact_for_output(src, secret_list))
        except Exception:  # pragma: no cover
            pass
    out = src
    for s in secret_list:
        out = out.replace(s, "[REDACTED]")
    # The guard, mirroring the kernel's typestate: no secret survives the scrub.
    if any(s in out for s in secret_list):
        raise ValueError("redaction guard failed: a secret survived the scrub")
    return out
