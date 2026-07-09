"""Detector: unsafe / colliding storage key.

Well-formed Soroban contracts namespace storage with a typed ``DataKey`` enum so
distinct maps never collide. Keying an entry directly on a raw scalar argument
(a bare ``u32`` id, a ``Symbol``, a ``BytesN``) shares one flat key space: a
value written under one logical map can be read or overwritten under another.
This flags storage access whose key is a raw non-``Address`` function argument
rather than a structured key. ``Address`` keys are collision-resistant and are
left quiet.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "unsafe-storage-key"

_KEY_ACCESS = re.compile(
    r"\.\s*(?:set|get|has|remove|update)\s*\(\s*&\s*(?P<key>\w+)"
)


class UnsafeStorageKey:
    id = "soroban.unsafe-storage-key"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            raw_params = {
                name: ty for name, ty in _common.params(fn) if ty != "Address"
            }
            if not raw_params:
                continue
            seen: set[str] = set()
            for m in _KEY_ACCESS.finditer(fn.body):
                key = m.group("key")
                if key not in raw_params or key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"storage in '{fn.name}' is keyed on raw argument "
                        f"'{key}' ({raw_params[key]}); use a typed DataKey enum "
                        f"to avoid key collisions"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                ))
        return findings


DETECTOR = UnsafeStorageKey()
register(DETECTOR)
