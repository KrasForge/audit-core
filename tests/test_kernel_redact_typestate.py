"""Kernel redaction-typestate seam — Python shim + fallback (#2060).

The Rust typestate (`Redacted<T>` / `Outcome<T>`) is enforced at compile time and
covered by the crate's `cargo test`; here we cover the Python shim's fallback path
(the only one that runs in CI), which mirrors the kernel's scrub-then-guard.
"""

from __future__ import annotations

import pytest

from audit_core import kernel


class TestRedactForOutput:
    def test_scrubs_secret_substring(self):
        out = kernel.redact_for_output("rpc=https://k:SECRETKEY@node hi", ["SECRETKEY"])
        assert "SECRETKEY" not in out
        assert "[REDACTED]" in out
        assert "hi" in out

    def test_multiple_secrets(self):
        out = kernel.redact_for_output("a=KEY1 b=KEY2", ["KEY1", "KEY2"])
        assert "KEY1" not in out and "KEY2" not in out

    def test_noop_without_secrets(self):
        assert kernel.redact_for_output("nothing to hide") == "nothing to hide"

    def test_empty_secrets_ignored(self):
        assert kernel.redact_for_output("keep", ["", "  x  ".strip() and "absent"]) == "keep"

    def test_guard_raises_if_mask_reintroduces_secret(self):
        # Pathological: the secret substring is contained in the mask itself, so the
        # scrub can't remove it — the guard refuses to emit rather than leak.
        with pytest.raises(ValueError):
            kernel.redact_for_output("xEDx", ["ED"])


class TestKernelInfoUnaffected:
    def test_fallback_backend_in_ci(self):
        # The native extension isn't built in CI → shim reports the fallback.
        info = kernel.kernel_info()
        assert info["backend"] in ("native", "fallback")
        assert set(info) == {"available", "backend", "version"}
