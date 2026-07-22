"""The Redacted / RedactedMapping newtype contract (#2048).

`redact` / `redact_mapping` are the only sanctioned constructors of the redacted
types, and `write_redacted` is the typed outward sink. At runtime the newtypes
are no-ops, so these tests pin the *behaviour* (guard runs, output unchanged
on disk); the type-level "raw str/dict cannot reach an outward channel" contract
is enforced by mypy (the migrated writers in sarif.py / manual_report_writing.py
type-check under the strict config).
"""

from __future__ import annotations

import json

from audit_core.redact import (
    redact,
    redact_mapping,
    write_redacted,
)


class TestRedactString:
    def test_redact_masks_secret_and_returns_str(self):
        out = redact("key=0x" + "a" * 64)
        assert "[REDACTED]" in out
        assert isinstance(out, str)  # NewType is a no-op at runtime

    def test_redact_leaves_ordinary_content(self):
        # An EVM address is not a secret shape.
        addr = "0x" + "1" * 40
        assert redact(addr) == addr


class TestRedactMapping:
    def test_scrubs_string_leaves(self):
        doc = {"finding": {"detail": "seed = " + " ".join(["abandon"] * 12)}}
        red = redact_mapping(doc)
        assert "[REDACTED" in json.dumps(red) or "abandon" not in json.dumps(red)

    def test_relativizes_paths_when_roots_given(self):
        doc = {"loc": "/home/alice/audit/x/src/F.sol:1"}
        red = redact_mapping(doc, roots=["/home/alice/audit/x"])
        blob = json.dumps(red)
        assert "/home/alice" not in blob

    def test_is_a_plain_dict_at_runtime(self):
        red = redact_mapping({"a": 1})
        assert isinstance(red, dict)
        assert red["a"] == 1


class TestWriteRedactedSink:
    def test_writes_json(self, tmp_path):
        red = redact_mapping({"ok": True})
        out = tmp_path / "sub" / "doc.json"
        write_redacted(out, red)
        assert json.loads(out.read_text()) == {"ok": True}

    def test_sarif_write_goes_through_sink(self, tmp_path):
        # write_sarif builds a RedactedMapping and writes it via write_redacted.
        from audit_core.sarif import write_sarif

        out = write_sarif(tmp_path)
        assert out.name == "findings.sarif"
        assert out.is_file()
        json.loads(out.read_text())  # valid JSON
