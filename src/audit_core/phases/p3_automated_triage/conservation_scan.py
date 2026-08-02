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
from pathlib import Path

from audit_core.frontend import parse_sources
from audit_core.kernel import strip_noncode
from audit_core.logic.typed_ir import Effect, Instr, ResourceOp, lower_function
from audit_core.models import StaticAnalysis, StaticAnalysisFinding, StaticAnalysisRun

_DASP = "DASP-Value Conservation"
# A matching value inflow that legitimately sources a credit.
_INFLOW_RE = re.compile(r"\bmsg\.value\b|transferFrom\s*\(|\bpayable\b")

# The frontend's state-var parser skips every ``mapping(...)`` declaration, so a
# debit written to a mapping (``claimable[user] -= assets``) was invisible to the
# lowering and the credit beside it read as unsourced — the checker fired a HIGH
# `inflation` on the repo's own clean ERC-7540 fixture (AsyncVault.deposit).
# Recover a contract's mapping slots here and lower against the full set (#2741).
_CONTRACT_HEAD_RE = re.compile(
    r"\b(?:abstract\s+)?(?:contract|interface|library)\s+(?P<name>\w+)[^{;]*\{",
)
_MAPPING_DECL_RE = re.compile(
    r"^\s*mapping\s*\(.*\)\s*"
    r"(?:(?:public|private|internal|constant|immutable|override)\s+)*"
    r"(?P<name>\w+)\s*(?:=[^;]*)?;",
)

# A credit only belongs to the conservation law when the slot it writes actually
# holds value. The typed IR marks *any* ``++``/``+=`` state write as a MINT, so
# ordinary non-value counters (``nonce += 1``, ``proposalCount++``) were reported
# as HIGH `asset-conservation` inflation. Gate the credit on a value-bearing
# target — a value-shaped slot name or an explicit ``mint``/``_mint`` call on the
# line — and withhold the signal otherwise (#2685).
_VALUE_NAME_RE = re.compile(
    r"balance|\bbal\b|share|supply|amount|deposit|withdraw|reserve|collateral"
    r"|debt|credit|stake|fund|asset|escrow|owed|claimable|reward|liquidity"
    r"|principal|payout|accrued|minted",
    re.IGNORECASE,
)
_MINT_CALL_RE = re.compile(r"\b_?mint\s*\(")
# The check is intra-procedural, so two shapes carry a source it cannot see and
# must not be guessed at (#2741 — both appear in the repo's own clean corpus):
# an internal/private helper is credited on behalf of its caller (the caller
# holds the debit), and a credit gated to a trusted caller is permissioned
# issuance — a trust-model property, not unsourced value duplication.
_AUTH_RE = re.compile(
    r"\bonly\w+|\brequiresAuth\b|\brestricted\b|msg\.sender\s*[=!]="
    r"|hasRole\s*\(|_?checkRole\s*\(|_?checkOwner\s*\(",
)
# Mirrors the typed IR's state-write test, so the same line the lowering called a
# write is the one we resolve back to its written slot(s).
_WRITE_TMPL = r"\b{v}\b(?:\s*\[[^\]]*\]|\s*\.\w+)*\s*(?:=(?!=)|[-+*/%]=|\+\+|--)"


def _match_brace(text: str, open_pos: int) -> int:
    """Index of the ``}`` matching the ``{`` at *open_pos* (or ``len(text)``)."""
    depth = 0
    for i in range(open_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


def _mapping_state_vars(source: str) -> dict[str, set[str]]:
    """Contract name → its ``mapping(...)`` state vars, which the frontend drops.

    Comments and string literals are blanked first so a brace inside either
    cannot throw the contract-body match off (#2741).
    """
    code = strip_noncode(source)
    out: dict[str, set[str]] = {}
    for m in _CONTRACT_HEAD_RE.finditer(code):
        body = code[m.end():_match_brace(code, m.end() - 1)]
        names = out.setdefault(m.group("name"), set())
        depth = 0
        for line in body.splitlines():
            decl = _MAPPING_DECL_RE.match(line) if depth == 0 else None
            if decl:
                names.add(decl.group("name"))
            depth = max(depth + line.count("{") - line.count("}"), 0)
    return out


def _written_vars(line: str, state_vars: set[str]) -> set[str]:
    """The state vars assigned on *line* (index/member accessors allowed)."""
    return {v for v in state_vars
            if re.search(_WRITE_TMPL.format(v=re.escape(v)), line)}


def _is_value_credit(instr: Instr, state_vars: set[str]) -> bool:
    """Whether a MINT instruction credits a value-bearing slot (#2685).

    A bare ``++``/``+=`` on a counter is not a value credit; without a
    value-shaped target or an explicit mint call the signal is withheld rather
    than guessed, because a bogus HIGH inflation costs an auditor as much as a
    missed one.
    """
    if _MINT_CALL_RE.search(instr.text):
        return True
    return any(_VALUE_NAME_RE.search(v) for v in _written_vars(instr.text, state_vars))


@dataclass(frozen=True, slots=True)
class ConservationIssue:
    contract: str
    function: str
    line: int
    kind: str  # inflation | leak
    detail: str
    #: Source file the issue is in. Omitted until #3348, so every finding shipped
    #: with ``file: ""`` and the locus lived only in the description prose —
    #: unroutable, and dropped or misrouted by anything keyed on ``file``.
    file: str = ""

    def to_dict(self) -> dict:
        return {"contract": self.contract, "function": self.function,
                "line": self.line, "kind": self.kind, "detail": self.detail,
                "file": self.file}


def find_conservation_issues(sources: list[tuple[str, str]]) -> list[ConservationIssue]:
    """Flag credits with no matching debit/inflow (value duplication / inflation)."""
    out: list[ConservationIssue] = []
    for (_, text), unit in zip(sources, parse_sources(sources), strict=True):
        mappings = _mapping_state_vars(text)
        for contract in unit.contracts:
            state_vars = {v.name for v in contract.state_vars}
            state_vars |= mappings.get(contract.name, set())
            for fn in contract.functions:
                if not fn.reachable or _AUTH_RE.search(
                    " ".join(fn.modifiers) + " " + fn.body
                ):
                    continue
                tf = lower_function(fn, state_vars)
                resources = [i.resource for i in tf.instrs if i.resource]
                # Only a credit to a value-bearing slot counts; the debit side
                # stays unfiltered, so any sink still clears the function.
                has_credit = any(_is_value_credit(i, state_vars) for i in tf.instrs
                                 if i.resource == ResourceOp.MINT)
                has_debit = ResourceOp.BURN in resources
                has_move = Effect.TRANSFER in tf.effects()
                has_inflow = bool(_INFLOW_RE.search(fn.body)) or fn.mutability == "payable"
                if has_credit and not (has_debit or has_move or has_inflow):
                    out.append(ConservationIssue(
                        contract.name, fn.name, fn.line, "inflation",
                        "credits value (mint / balance increase) with no matching debit "
                        "or inflow, so value is duplicated off the conservation law",
                        file=unit.path,
                    ))
    return out


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_conservation_issues(sources):
        out.append(StaticAnalysisFinding(
            detector="asset-conservation",
            severity="high",
            file=issue.file,
            line=issue.line,
            description=f"[{_DASP}] {issue.contract}.{issue.function}: {issue.detail}",
            confidence="medium",
        ))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    """Gather the repo's Solidity and run :func:`scan_findings` over it.

    The uniform CLI (`_SCAN_SPECS`) and MCP (`_SCAN_TOOL_SPECS`) registration
    tables both call ``scan_repo``. This module only ever exposed
    ``scan_findings(sources)``, so it could not be registered in either — and
    with no entrypoint it was unreachable from a CLI or an agent-driven audit
    even though ``build_run`` already advertised ``command="audit-core
    conservation-scan"``. The p3-triage skill's own checklist listed seven opt-in standalone
    passes while ``scan_all`` excludes nine, so the two omitted detectors were
    invisible from both directions. (#3301)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))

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
