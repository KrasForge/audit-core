"""Detector: generic type confusion.

Move's type system is the access-control mechanism for generic resources: a
function generic over ``T`` that mints or unpacks ``Coin<T>`` must require a
*witness* of ``T`` (a value only the defining module can produce), otherwise any
caller can instantiate it with a type they control. A public generic function
whose type parameter appears in its return but never as a parameter type is the
tell-tale of this confusion.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "generic-type-confusion"

_GENERIC_FN = re.compile(
    r"(?P<vis>public(?:\s*\([^)]*\))?|entry)\s+(?:entry\s+)?fun\s+(?P<name>\w+)\s*"
    r"<(?P<tparams>[^>]+)>\s*\((?P<params>[^)]*)\)(?P<sig>[^{;]*)"
)


def _type_param_names(tparams: str) -> list[str]:
    names = []
    for part in tparams.split(","):
        part = part.strip().replace("phantom ", "")
        # a bound like `T: store` -> take the name
        name = part.split(":")[0].strip()
        if name:
            names.append(name)
    return names


def _has_witness(param_name: str, params: str) -> bool:
    return bool(re.search(rf":\s*&?(?:mut\s+)?{re.escape(param_name)}\b", params))


class GenericTypeConfusion:
    id = "move.generic-type-confusion"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m in _GENERIC_FN.finditer(sf.text):
                params = m.group("params")
                sig = m.group("sig") or ""
                for tp in _type_param_names(m.group("tparams")):
                    used_in_return = re.search(rf"\b{re.escape(tp)}\b", sig) is not None
                    if used_in_return and not _has_witness(tp, params):
                        findings.append(Finding(
                            detector=self.id,
                            category=self.category,
                            severity="high",
                            confidence=0.45,
                            message=(
                                f"public generic '{m.group('name')}' produces "
                                f"'{tp}' with no witness parameter of '{tp}'"
                            ),
                            file=sf.path,
                            line=sf.text.count("\n", 0, m.start()) + 1,
                            function=m.group("name"),
                        ))
                        break
        return findings


DETECTOR = GenericTypeConfusion()
register(DETECTOR)
