"""Phase 3/4 — linear/affine asset-conservation checker (#2105).

Inflation / phantom-balance / burn-without-debit bugs are caught today only by
scattered heuristics (``rounding_scan``, ``accrual_scan``, …). Treating value as a
**linear resource** — every credit must have a matching debit or an external
inflow — makes the whole class one law: a function that credits an account
(``+=`` / ``mint``) with no matching source **duplicates** value (inflation). This
runs that conservation check over the typed IR's linear layer (#2101), folding
into ``static-analysis.json``.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass

from audit_core.frontend import parse_sources
from audit_core.logic.typed_ir import Effect, ResourceOp, lower_function
from audit_core.models import StaticAnalysis, StaticAnalysisFinding, StaticAnalysisRun

_DASP = "DASP-Value Conservation"
# A matching value inflow that legitimately sources a credit.
_INFLOW_RE = re.compile(r"\bmsg\.value\b|transferFrom\s*\(|\bpayable\b")


@dataclass(frozen=True, slots=True)
class ConservationIssue:
    contract: str
    function: str
    line: int
    kind: str  # inflation | leak
    detail: str

    def to_dict(self) -> dict:
        return {"contract": self.contract, "function": self.function,
                "line": self.line, "kind": self.kind, "detail": self.detail}


def find_conservation_issues(sources: list[tuple[str, str]]) -> list[ConservationIssue]:
    """Flag credits with no matching debit/inflow (value duplication / inflation)."""
    out: list[ConservationIssue] = []
    for unit in parse_sources(sources):
        for contract in unit.contracts:
            state_vars = {v.name for v in contract.state_vars}
            for fn in contract.functions:
                tf = lower_function(fn, state_vars)
                resources = [i.resource for i in tf.instrs if i.resource]
                has_credit = ResourceOp.MINT in resources
                has_debit = ResourceOp.BURN in resources
                has_move = Effect.TRANSFER in tf.effects()
                has_inflow = bool(_INFLOW_RE.search(fn.body)) or fn.mutability == "payable"
                if has_credit and not (has_debit or has_move or has_inflow):
                    out.append(ConservationIssue(
                        contract.name, fn.name, fn.line, "inflation",
                        "credits value (mint / balance increase) with no matching debit "
                        "or inflow — value is duplicated off the conservation law",
                    ))
    return out


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_conservation_issues(sources):
        out.append(StaticAnalysisFinding(
            detector="asset-conservation",
            severity="high",
            file="",
            line=issue.line,
            description=f"[{_DASP}] {issue.contract}.{issue.function}: {issue.detail}",
            confidence="medium",
        ))
    return out


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(tool="conservation-scan",
                             command="audit-core conservation-scan",
                             pathFilters=[], findings=findings)


def fold_into_static_analysis(existing: dict | None, findings: list[StaticAnalysisFinding]) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
