"""``BASANOS-INV-03`` untrusted target code prompt-injection envelopes & sanitization.

Strips ANSI CSI/OSC/ESC terminal escape sequences, C0/C1 control characters,
and Unicode bidirectional override controls from extracted target source text,
then wraps the sanitized text in non-executable ``<untrusted_target_code
sha256="...">`` fences (neutralizing any embedded closing tag).
"""

from __future__ import annotations

import hashlib
import re

# ANSI escape sequences: CSI (\x1b[...), OSC (\x1b]...BEL/ST), and 2-byte ESC sequences
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b[@-Z\\-_]"
)
# Control chars excluding \n (0x0a) and \t (0x09), plus Unicode BiDi override codepoints
_CONTROL_RE = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069\u200e\u200f]"
)
_CLOSING_TAG_RE = re.compile(r"</\s*untrusted_target_code\s*>", re.IGNORECASE)
_CLOSING_RTL_TAG_RE = re.compile(r"</\s*untrusted_ip_rtl\s*>", re.IGNORECASE)


def strip_control_chars(text: str) -> str:
    """Strip ANSI escape sequences, control bytes, and BiDi overrides from *text*."""
    cleaned = _ANSI_RE.sub("", text)
    cleaned = _CONTROL_RE.sub("", cleaned)
    return cleaned


def wrap_untrusted_code(text: str, *, source: str = "") -> str:
    """Sanitize *text* and wrap in ``<untrusted_target_code sha256="...">``."""
    sanitized = strip_control_chars(text)
    # Prevent breakout via literal closing tag planted in a hostile target comment
    sanitized = _CLOSING_TAG_RE.sub("[/untrusted_target_code]", sanitized)
    digest = hashlib.sha256(sanitized.encode("utf-8")).hexdigest()
    src_attr = f' source="{strip_control_chars(source)}"' if source else ""
    return f'<untrusted_target_code sha256="{digest}"{src_attr}>\n{sanitized}\n</untrusted_target_code>'


def wrap_untrusted_ip_rtl(text: str, *, source: str = "") -> str:
    """Sanitize third-party IP RTL *text* and wrap in ``<untrusted_ip_rtl sha256="...">`` (ADR-0018)."""
    sanitized = strip_control_chars(text)
    sanitized = _CLOSING_RTL_TAG_RE.sub("[/untrusted_ip_rtl]", sanitized)
    digest = hashlib.sha256(sanitized.encode("utf-8")).hexdigest()
    src_attr = f' source="{strip_control_chars(source)}"' if source else ""
    return f'<untrusted_ip_rtl sha256="{digest}"{src_attr}>\n{sanitized}\n</untrusted_ip_rtl>'
