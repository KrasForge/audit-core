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

from audit_core.frontend import ContractNode, parse_sources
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

#: How many blind contracts the limitation names before it summarises the rest.
#: A monorepo can carry hundreds, and a 400-name string is not read by anyone.
_LIMITATION_NAME_CAP = 8


#: Why the lowering recovered no credit, keyed to the sentence that says it.
#: The limitation used to assert ONE cause for every blind contract -- "each
#: credits value only by calling a mint function" -- which was a fixed string,
#: not a measurement. On the reported target it was false for every contract it
#: named: `Vault` writes its ledger credits as `poolAmounts[t] = poolAmounts[t]
#: + a` (#3730, now lowered), and `LiquidCro` keeps its slots in a base contract
#: in another file, so no line in it lowered to a state write at all. A reader
#: acting on that sentence looks for a mint call that is not the reason, and the
#: real reason -- which is fixable, and was -- stays invisible. Name the cause
#: this contract actually hit. (#3731)
_BLIND_CALL_STYLE = (
    "credit value only by calling a mint function, and the linear lowering "
    "carries a credit only on a state-variable write, so it recovered no "
    "credit there"
)
_BLIND_INHERITED_STATE = (
    "declare no state variable in their own file -- the slots they credit are "
    "declared in a base contract, and the lowering resolves state per contract, "
    "so no line in them lowered to a state write at all"
)
_BLIND_NAME_GATE = (
    "do write a credit the lowering recovered, but to a slot whose name is not "
    "value-shaped, so the value-name gate (#2685) withheld it"
)


def _blind_reason(
    contract: ContractNode, state_vars: set[str], mint_instrs: int,
) -> str:
    """Which of the three blindnesses this contract hit. Pure. (#3731)"""
    if mint_instrs:
        return _BLIND_NAME_GATE
    if not state_vars and contract.bases:
        return _BLIND_INHERITED_STATE
    return _BLIND_CALL_STYLE


def _credit_blind_contracts(sources: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Contracts that credit value only through a call the lowering cannot see.

    Returns ``(contract name, reason)`` pairs -- see :func:`_blind_reason` for
    why the reason is measured per contract rather than asserted. (#3731)

    The typed IR attaches ``ResourceOp.MINT`` **only** to a line that writes a
    state variable (``typed_ir._classify``), so an inherited ``_mint(to, amt)``
    -- the overwhelmingly common way Solidity issues value, and the whole credit
    surface of every OpenZeppelin ERC-20/721/777 token -- lowers to no resource
    op at all. ``_MINT_CALL_RE`` only ever *filters* an instruction the IR has
    already labelled MINT, so it cannot recover that shape either.

    Closing the gap in the producer is NOT the fix: lowering a call-style
    ``mint(`` as a credit takes this pass from 37 to 179 hits over the 104-repo
    Web3Bugs corpus, and the new hits are dominated by legitimate issuance the
    law has no way to source -- ``UniswapV2Pair.mint`` (sourced by a balance
    delta), a claim whose debit is written ``x = x - a`` rather than ``-=``, a
    position-NFT mint, a constructor mint, test mocks. The credit side cannot be
    widened without a debit vocabulary of the same reach, and reward issuance
    stays unsourced by design even then. So the pass stays silent and says so.
    (#3728)
    """
    blind: list[tuple[str, str]] = []
    for (_, text), unit in zip(sources, parse_sources(sources), strict=True):
        mappings = _mapping_state_vars(text)
        for contract in unit.contracts:
            bodies = "\n".join(fn.body for fn in contract.functions)
            if not _MINT_CALL_RE.search(bodies):
                continue
            state_vars = {v.name for v in contract.state_vars}
            state_vars |= mappings.get(contract.name, set())
            mints = [
                instr
                for fn in contract.functions
                for instr in lower_function(fn, state_vars).instrs
                if instr.resource == ResourceOp.MINT
            ]
            if any(_is_value_credit(instr, state_vars) for instr in mints):
                continue
            blind.append(
                (contract.name, _blind_reason(contract, state_vars, len(mints))))
    return blind


def coverage_limitation_for(repo: Path) -> str:
    """Say it when the conservation law was never actually evaluated. (#3728)

    A mint/burn protocol whose credits are all call-style produced a run row of
    ``status: ok, findings: 0, skippedReason: "", coverageLimitation: ""``. That
    row is indistinguishable from "conservation verified" for a contract on
    which nothing was checked. The sibling sound-analysis pass grew the same
    hook for the same reason (#3647, ``effect_scan``); this one never did.

    One clause per cause, over the contracts that actually hit it, because a
    single asserted cause was wrong about every contract it named (#3731).
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    try:
        blind = _credit_blind_contracts(gather_sources(Path(repo)))
    except (OSError, ValueError):
        return ""
    if not blind:
        return ""
    by_reason: dict[str, set[str]] = {}
    for name, reason in blind:
        by_reason.setdefault(reason, set()).add(name)
    total = len({name for name, _ in blind})
    clauses = []
    for reason in (_BLIND_CALL_STYLE, _BLIND_INHERITED_STATE, _BLIND_NAME_GATE):
        names = sorted(by_reason.get(reason, ()))
        if not names:
            continue
        shown = ", ".join(names[:_LIMITATION_NAME_CAP])
        if len(names) > _LIMITATION_NAME_CAP:
            shown += f" and {len(names) - _LIMITATION_NAME_CAP} more"
        clauses.append(f"{len(names)} ({shown}) {reason}")
    return (
        f"the conservation law was not evaluated in {total} contract(s): "
        + "; ".join(clauses)
        + ". Zero findings in those contracts is UNKNOWN, not clean"
    )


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
