"""Detector: a public signal the constraints never bind.

`component main {public [a, b]}` names the inputs the *verifier* is handed. A
public input that no constraint mentions is one the verifier checks nothing
about: the proof is equally valid for every value of it, so a protocol treating
that value as attested (a recipient, an amount, a root) is trusting a number the
proof does not cover.

Distinct from circomspect's `CS0006` on purpose. That rule fires for any unused
signal and says "the signal is not used by the template" — an accurate but
severity-flattening statement, because circomspect does not read the
`component main {public [...]}` list and so cannot tell an unused *private*
intermediate (hygiene) from an unbound *public input* (a soundness gap the
verifier cannot see). The pack has the main component parsed, so it can. (#3706)
"""

from __future__ import annotations

from audit_core.circom.checks import _common
from audit_core.circom.detectors import DetectorContext, register
from audit_core.circom.findings import Finding

_CATEGORY = "public-signal-binding"


class PublicSignalBinding:
    id = "circom.public-signal-binding"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        main = ctx.circuit.main
        if main is None or not main.public_signals:
            return []
        tmpl = ctx.circuit.template_named(main.template)
        if tmpl is None:
            # The entry template lives in a file outside the analysed set (a
            # vendored include, say). Saying nothing is right — the check has
            # not seen the constraints and must not claim they are absent.
            return []

        declared = {s.name for s in tmpl.signals}
        findings: list[Finding] = []
        for name in main.public_signals:
            if name not in declared:
                continue  # not a signal of the entry template; circom would reject
            if _common.constrains(tmpl.body, name):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.6,
                message=(
                    f"'{name}' is declared public on `component main` but no "
                    f"constraint in template '{tmpl.name}' mentions it, so the "
                    f"proof attests nothing about a value the verifier is "
                    f"handed as a public input"
                ),
                file=main.file,
                line=main.line,
                context=main.template,
            ))
        return findings


DETECTOR = PublicSignalBinding()
register(DETECTOR)
