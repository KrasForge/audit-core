"""Phase 3 - ERC-7683 cross-chain intent settlement safety pass.

ERC-7683 standardises cross-chain *intents*: a user signs an order on an origin
chain, a permissionless *filler* fulfils it on the destination chain, and a
settlement layer (often backed by a cross-chain oracle / attestation) repays the
filler on the origin chain. The order/intent surface — ``open`` / ``resolve`` /
``fill`` / ``fillOrder``, the ``OrderData`` / ``ResolvedCrossChainOrder`` structs,
and the settler / filler / oracle roles — adds a family of settlement bugs that
are cheap to flag from source:

* a ``fill`` that consumes filler-supplied ``originData`` / ``fillerData`` without
  validating it against the resolved order — the filler controls those bytes, so
  an unchecked decode lets it settle terms the user never signed;
* settlement that trusts a cross-chain oracle / attestation with no source or
  replay binding (``nonce`` / ``orderId`` / ``chainId`` / a consumed-order map),
  so a valid attestation can be replayed or bound to the wrong order;
* an order flow that models a ``fillDeadline`` / ``openDeadline`` but never
  enforces its expiry, so a stale order stays fillable forever;
* a repayment / settlement address taken straight from filler input with no
  check, letting the filler redirect funds.

Scoped to files that reference the ERC-7683 order/settlement surface. Heuristic,
folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import strip_noncode

# ERC-7683 order / settlement scope markers.
_INTENT_RE = re.compile(
    r"ERC-?7683|CrossChainOrder|ResolvedCrossChainOrder|GaslessCrossChainOrder"
    r"|OnchainCrossChainOrder|OrderData\b|originData|fillerData|fillDeadline"
    r"|openDeadline|orderDataType|IOriginSettler|IDestinationSettler")


# Settlement-flow entry points.
_FILL_FN = ("fill", "fillOrder", "fillOrderOutputs")
_SETTLE_FN = ("settle", "settleOrders", "finalize", "finalizeOrder", "handle",
              "receiveMessage")

# Order-validation markers: a fill that carries any of these binds the filler
# bytes to the resolved order rather than trusting them blindly. A bare require /
# revert / keccak is NOT order binding (an unrelated `require(msg.sender ==
# filler)` must not count), so require a real order-binding token. (#1070)
# Binding is also recognised when it is routed through a helper call —
# `_bindToOrder(...)`, `_validateOrderData(...)`, `verifyOrderProof(...)` — where
# the literal order token lives inside the helper and not at the call site. (#1909)
_ORDER_VALIDATION_RE = re.compile(
    r"resolvedOrder|ResolvedCrossChainOrder|\b_?resolve\w*\s*\("
    r"|orderId\s*==|==\s*orderId|verifyOrder|_validateOrder|_checkOrder"
    r"|orderHash|originDataHash|ORDER_TYPEHASH|\border\s*\."
    r"|\b_?bind\w*\s*\("
    r"|\b_?(?:validate|verify|check|assert)\w*[Oo]rder\w*\s*\(")

# Replay / source binding on a settlement: a consumed-order map, a nonce, or a
# chain/order id check. The consumed-map alternatives are name-prefix/suffix
# forms: the old literals required the map to be named exactly `filled` /
# `used` / `settled`, so the `settledOrders[orderId]` / `usedOrders[orderId]`
# a real settler writes did not count and a correctly replay-protected settler
# was still flagged `unbound-settlement-oracle` at HIGH. `orderId` — named by
# the docstring and the emitted rationale as one of the bindings — now counts
# too, but only where it is actually *checked* (compared, or used as a map
# key on a *consumed-order* map); a bare parameter mention such as
# `_release(orderId)` binds nothing and must not silence the detector. (#2605)
#
# The map's *name* has to carry the consumed-order sense. A bare `[orderId]`
# alternative also matched `orderData[orderId] = attestation` — storing the
# attestation under the id is a data write, not a replay guard, and accepting it
# silenced the labeled `intent_settle_oracle` benchmark case, which is exactly
# the bug this detector exists for: the attestation is verified but never bound
# to the order, so an attestation for order A settles order B.
_REPLAY_BIND_RE = re.compile(
    r"\b\w*(?:filled|processed|used|consumed|seen|executed|settled|claimed)"
    r"\w*\s*\["
    r"|\borderId\s*==|==\s*orderId\b"
    r"|\bnonce\b|chainId|require\s*\(\s*!|_markUsed|_consume")

# A cross-chain oracle / attestation the settlement trusts.
_ORACLE_RE = re.compile(
    r"oracle|attestation|\battest\b|\bproof\b|\bverify\b|isValidated"
    r"|settlementOracle|IOracle", re.IGNORECASE)

# Filler-supplied input.
_FILLER_INPUT_RE = re.compile(r"fillerData|originData")

# A value / token payout.
_VALUE_OUT_RE = re.compile(
    r"\.transfer\s*\(|safeTransfer\s*\(|\.call\s*\{\s*value|sendValue\s*\(")

# Deadline enforcement: the field name, a timestamp comparison, or an expiry
# check routed through a helper (`_notExpired(...)`, `require(!isExpired(...))`)
# that keeps the literal deadline token out of the caller body. (#1909)
_DEADLINE_RE = re.compile(r"[Dd]eadline|block\.timestamp|[Ee]xpir")


@dataclass(frozen=True)
class IntentIssue:
    """An ERC-7683 cross-chain intent settlement exposure."""

    shape: str  # unvalidated-filler-data | unbound-settlement-oracle
    #             | missing-deadline-enforcement | filler-controlled-repayment
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def find_intent_issues(sources: list[tuple[str, str]]) -> list[IntentIssue]:
    """Flag ERC-7683 cross-chain intent settlement hazards in intent files."""
    issues: list[IntentIssue] = []
    for path, raw in sources:
        # Blank comments and string literals before matching so an order-binding /
        # replay / deadline token that appears only in a comment (e.g.
        # `// TODO check against order.recipient`) is not read as real enforcement
        # and does not suppress a finding — nor a keyword hidden in a comment fake
        # one. strip_noncode replaces each span with same-length spaces, so every
        # offset — and hence every reported line — is unchanged. (#1909)
        text = strip_noncode(raw)
        if not _INTENT_RE.search(text):
            continue
        models_deadline = bool(re.search(r"fillDeadline|openDeadline", text))

        for name, body, line in _func_bodies(text):
            is_fill = name in _FILL_FN
            is_settle = name in _SETTLE_FN

            # 1. fill consumes filler-supplied bytes with no order validation.
            if is_fill and _FILLER_INPUT_RE.search(body) \
                    and not _ORDER_VALIDATION_RE.search(body):
                issues.append(IntentIssue(
                    "unvalidated-filler-data", path, line, f"function {name}",
                    f"{name} consumes filler-supplied originData/fillerData "
                    "without validating it against the resolved order; the filler "
                    "controls those bytes, so it can settle terms the user never "
                    "signed — bind the decoded data to the resolved order "
                    "(keccak/orderId) before acting on it"))

            # 2. settlement trusts an oracle/attestation with no replay binding.
            if is_settle and _ORACLE_RE.search(body) \
                    and not _REPLAY_BIND_RE.search(body):
                mo = _ORACLE_RE.search(body)
                assert mo is not None  # guarded by the search() in the if above
                issues.append(IntentIssue(
                    "unbound-settlement-oracle", path,
                    line + body.count("\n", 0, mo.start()), mo.group(0).strip(),
                    f"{name} trusts a cross-chain oracle/attestation with no "
                    "source or replay binding (nonce / orderId / chainId / a "
                    "consumed-order map); a valid attestation can be replayed or "
                    "bound to the wrong order"))

            # 3. fill flow models a deadline it never enforces. Scoped to fill:
            #    an open/resolve function never carries the filler bytes this arm
            #    requires, so an `is_open` disjunct here would be dead. (#1909)
            if is_fill and models_deadline \
                    and _FILLER_INPUT_RE.search(body) \
                    and not _DEADLINE_RE.search(body):
                issues.append(IntentIssue(
                    "missing-deadline-enforcement", path, line, f"function {name}",
                    f"{name} settles an order whose model carries a "
                    "fillDeadline/openDeadline, but the function never enforces "
                    "expiry; a stale order stays fillable forever — require "
                    "block.timestamp <= the order deadline"))

            # 4. repayment address taken from filler input with no order binding.
            #    A bare require is not a recipient check — tie it to order binding.
            if (is_fill or is_settle) and _FILLER_INPUT_RE.search(body) \
                    and _VALUE_OUT_RE.search(body) \
                    and not _ORDER_VALIDATION_RE.search(body):
                mv = _VALUE_OUT_RE.search(body)
                assert mv is not None  # guarded by the search() in the if above
                issues.append(IntentIssue(
                    "filler-controlled-repayment", path,
                    line + body.count("\n", 0, mv.start()), mv.group(0).strip(),
                    f"{name} pays out to an address derived from filler-supplied "
                    "input with no validation; the filler can redirect the "
                    "repayment/settlement — take the recipient from the resolved "
                    "order and check it"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc7683-intent"
_META = {
    "unvalidated-filler-data": ("high", "medium"),
    "unbound-settlement-oracle": ("high", "medium"),
    "missing-deadline-enforcement": ("medium", "medium"),
    "filler-controlled-repayment": ("high", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_intent_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="intent-scan", command="audit-core intent-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
