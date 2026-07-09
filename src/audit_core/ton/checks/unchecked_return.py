"""Detector: unchecked dict-lookup return (#741).

FunC's dictionary getters (``udict_get?``/``idict_get?``/``dict_get?`` and
their ``_ref``/``_builder`` siblings) follow the stdlib's ``?``-suffix
convention: they return ``(value, found_flag)``, where ``value`` is
meaningless (a null slice/zero) when ``found_flag`` is false. A destructuring
assignment that discards the flag (bound to ``_``) or never reads it again
afterward silently proceeds with whatever the failed lookup happened to
return -- an allowlist/registry/wallet-index miss reads as "found with a
default value" instead of "not found". We flag a dict-getter assignment whose
found-flag is either explicitly discarded or never referenced again in the
rest of the function.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "unchecked-return"

_DICT_GET_ASSIGN = re.compile(
    r"(?:var\s+)?\(\s*(?:[A-Za-z_]\w*\s+)?(?P<val>[A-Za-z_]\w*)\s*,\s*"
    r"(?:[A-Za-z_]\w*\s+)?(?P<flag>[A-Za-z_]\w*)\s*\)\s*=\s*[^;\n]*?"
    r"\w*dict_get\w*\??\s*\("
)


class UncheckedReturn:
    id = "ton.unchecked-return"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            for m in _DICT_GET_ASSIGN.finditer(fn.body):
                flag = m.group("flag")
                if flag == "_":
                    unchecked = True
                else:
                    rest = fn.body[m.end():]
                    unchecked = re.search(rf"\b{re.escape(flag)}\b", rest) is None
                if not unchecked:
                    continue
                line_offset = fn.body.count("\n", 0, m.start())
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{fn.name}' discards the found-flag "
                        f"('{m.group('val')}', '{flag}') from a dict lookup; "
                        f"a failed lookup's default value can be used as if "
                        f"it were found"
                    ),
                    file=fn.file,
                    line=fn.line + line_offset,
                    context=fn.name,
                ))
        return findings


DETECTOR = UncheckedReturn()
register(DETECTOR)
