"""The optional native-kernel shim and its regex fallback (#2053).

In CI the native `audit_core._kernel` extension is not built, so these tests run
the fallback path; on a box where `kernel/` has been built they run the native
one. They must pass either way — the shim must report its backend consistently,
must not crash, and its `strip_noncode` seam must be byte-identical to the
pure-Python core it wraps whichever path is live.
"""

from __future__ import annotations

from audit_core import kernel
from audit_core.phases.p3_automated_triage import _solparse
from audit_core.tools_report import report_dict


class TestPresence:
    def test_presence_fields_agree(self):
        # CI does not build the Rust extension, but a developer box may (see
        # kernel/README.md), so assert the three presence fields stay *consistent*
        # rather than pinning the backend — pinning made a successful local build
        # look like a test failure.
        if kernel.is_available():
            assert kernel.backend() == kernel.NATIVE
            assert kernel.version() is not None
        else:
            assert kernel.backend() == kernel.FALLBACK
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
        # Non-ASCII. Every sample above is pure ASCII, which is why the native
        # seam shipped two bugs nothing caught: it sliced `&src[i..i + 1]` at a
        # byte offset (panicking with "not a char boundary" the moment a code
        # character was multi-byte) and blanked spans one space *per byte*
        # rather than per character, drifting every later column. Solidity
        # sources carry these routinely — NatSpec prose, and the homoglyph /
        # zero-width characters `unicode_scan` exists to find.
        "uint x; // цена в рублях\ncode();",          # multi-byte in a comment
        "contract Ω { uint π; }",                     # multi-byte in *code*
        'string s = "héllo wörld"; // ünïcode',       # multi-byte in a string
        "a​ = 1; /* zero​width */ b();",    # zero-width space (3 bytes)
        "/* 🔥 emoji in a block comment 🔥 */ f();",   # 4-byte characters
        'x = "\\u00e9scaped"; // trailing',            # escape next to non-ASCII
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
        assert d["kernel"] == kernel.kernel_info()

    def test_format_report_mentions_kernel(self):
        from audit_core.tools_report import format_report

        assert "Native kernel" in format_report()
