"""The optional native-kernel shim and its regex fallback (#2053).

In CI the native `audit_core._kernel` extension is not built, so these tests run
the fallback path: the shim must report `fallback`, must not crash, and its
`strip_noncode` seam must be byte-identical to the pure-Python core it wraps.
"""

from __future__ import annotations

from audit_core import kernel
from audit_core.phases.p3_automated_triage import _solparse
from audit_core.tools_report import report_dict


class TestPresence:
    def test_backend_is_fallback_without_native_build(self):
        # The Rust extension is not built in CI.
        assert kernel.backend() == kernel.FALLBACK
        assert kernel.is_available() is False
        assert kernel.version() is None

    def test_kernel_info_shape(self):
        info = kernel.kernel_info()
        assert set(info) == {"available", "backend", "version"}
        assert info["backend"] in {"native", "fallback"}
        assert isinstance(info["available"], bool)


class TestSeamMatchesFallback:
    _SAMPLES = [
        'contract C { uint x; /* comment */ function f() { x = 1; } }',
        'string s = "a // not a comment"; // real comment',
        "unterminated /* block to eof",
        'a = "unterminated string',
        "// only a line comment\ncode();",
        "",
    ]

    def test_strip_noncode_matches_solparse(self):
        for src in self._SAMPLES:
            assert kernel.strip_noncode(src) == _solparse.strip_noncode(src)

    def test_strip_noncode_strings_false_matches(self):
        for src in self._SAMPLES:
            assert kernel.strip_noncode(src, strings=False) == _solparse.strip_noncode(
                src, strings=False
            )

    def test_length_preserved(self):
        for src in self._SAMPLES:
            assert len(kernel.strip_noncode(src)) == len(src)


class TestToolsReportIntegration:
    def test_report_dict_includes_kernel(self):
        d = report_dict()
        assert "kernel" in d
        assert d["kernel"]["backend"] == "fallback"

    def test_format_report_mentions_kernel(self):
        from audit_core.tools_report import format_report

        assert "Native kernel" in format_report()
