"""Phase 3 - smart-account & approval extension safety pass.

Three newer smart-account / approval EIPs each add an easy-to-miss check:

* **ERC-7710 / ERC-7715** (delegation & permissions): a delegation-redemption path
  must enforce the delegation's *caveats* (the scope the delegator granted). A
  ``redeemDelegation`` that executes without running the caveat enforcers grants an
  unrestricted delegation;
* **ERC-7484** (module attestation registry): an ERC-7579 account that trusts a
  registry must actually query it (``registry.check(module)``) before installing a
  module — an ``installModule`` that skips the attestation check installs unvetted
  code;
* **ERC-7674** (transient approvals): a transient (EIP-1153) approval lives until
  the end of the transaction. Setting one and then making an external call in the
  same function leaves the approval live for a reentrant callee to spend.

Scoped to files that reference the relevant surface. Heuristic, low-confidence,
folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import strip_noncode

_SCOPE_RE = re.compile(
    r"ERC-?7710|ERC-?7715|ERC-?7484|ERC-?7674|redeemDelegation|DelegationManager"
    r"|IERC7484|trustAttesters|temporaryApprove|transientApprove|\bCaveat\b"
    # ERC-6900 names its install entry points installValidation / installExecution
    # / installPlugin; scoping on installModule alone dropped a whole ERC-6900
    # account out of the pass unless it happened to mention IERC7484. (#2767)
    r"|install(?:Module|Validation|Validator|Execution|Plugin)")

# Caveat enforcement on a delegation redemption.
_CAVEAT_RE = re.compile(
    r"caveat|enforcer|Caveat|_enforceCaveats|beforeAllHook|beforeHook"
    r"|afterHook|_enforce", re.IGNORECASE)
_REDEEM_FN = ("redeemDelegation", "redeemDelegations")

# Registry attestation check on a module install.
_REGISTRY_SCOPE_RE = re.compile(r"ERC-?7484|IERC7484|trustAttesters|registry",
                                re.IGNORECASE)
_REGISTRY_CHECK_RE = re.compile(
    r"\.check\s*\(|\.checkN\s*\(|_checkRegistry|trustAttesters|\battest",
    re.IGNORECASE)
# An install entry point is matched by *prefix*, not by an exact-name tuple — the
# same test modular_account_scan uses. The old tuple listed the internal
# ``_installValidation`` but not the public ``installValidation`` (nor
# ``installExecution`` / ``installPlugin``), so on an ERC-6900 account the
# attestation check never ran on the path an attacker actually calls: the identical
# body was flagged under the internal name and silent under the public one. (#2767)
_INSTALL_PREFIX = "install"
# ``installed`` is a state getter, not an install path — excluding it keeps the
# prefix test from manufacturing a false alarm on a read-only accessor.
_NOT_INSTALL_FN = ("installed",)


def _is_install_fn(name: str) -> bool:
    """True for a module-install entry point, public or internal. (#2767)"""
    bare = name.lstrip("_").lower()
    return bare.startswith(_INSTALL_PREFIX) and bare not in _NOT_INSTALL_FN


# Transient approval + a same-function external call, with no clear.
_TRANSIENT_APPROVE_RE = re.compile(r"temporaryApprove|transientApprove|ERC-?7674")
_CALL_OUT_RE = re.compile(
    r"\.call\s*\{|\.call\s*\(|transferFrom\s*\(|safeTransferFrom\s*\(")
# A clear zeroes the *transient approval* — the same transient-approve call with a
# 0 amount (``temporaryApprove(spender, 0)``) or an explicit clear helper. Tying it
# to the approve identifier avoids reading any unrelated ``foo(x, 0)`` call as a
# clear (which would suppress a real live-approval callout).
_CLEAR_RE = re.compile(
    r"(?:temporaryApprove|transientApprove)\s*\([^;{}]*,\s*0\s*\)"
    r"|_clearTransient|_clearTemporary")


@dataclass(frozen=True)
class AaExtIssue:
    """A smart-account / approval extension exposure."""

    shape: str  # erc7710-delegation-no-caveat | erc7484-module-no-attestation
    #             | erc7674-transient-approval-live-callout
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


def find_aa_ext_issues(sources: list[tuple[str, str]]) -> list[AaExtIssue]:
    """Flag ERC-7710/7715/7484/7674 smart-account extension hazards."""
    issues: list[AaExtIssue] = []
    for path, text in sources:
        # Strip comments / string literals first so a caveat / registry-check /
        # clear token that appears only in a comment cannot suppress the matching
        # finding (a false negative). strip_noncode blanks each span to spaces of
        # the same length, so every offset — and hence the line math below — is
        # unchanged.
        text = strip_noncode(text)
        if not _SCOPE_RE.search(text):
            continue
        has_registry = bool(_REGISTRY_SCOPE_RE.search(text))

        for name, body, line in _func_bodies(text):
            # 1. delegation redemption with no caveat enforcement.
            if name in _REDEEM_FN and not _CAVEAT_RE.search(body):
                issues.append(AaExtIssue(
                    "erc7710-delegation-no-caveat", path, line,
                    f"function {name}",
                    f"{name} executes a delegation without enforcing its caveats "
                    "(the scope the delegator granted); the delegate can act beyond "
                    "the intended permission — run the caveat enforcers before "
                    "executing"))

            # 2. module install with no registry attestation check.
            if has_registry and _is_install_fn(name) \
                    and not _REGISTRY_CHECK_RE.search(body):
                issues.append(AaExtIssue(
                    "erc7484-module-no-attestation", path, line,
                    f"function {name}",
                    f"{name} installs a module without querying the ERC-7484 "
                    "attestation registry (registry.check(module)); unvetted module "
                    "code is installed — check the module against the trusted "
                    "attesters before install"))

            # 3. transient approval set, then an external call in the same
            #    function, with no clear — live for a reentrant callee.
            if _TRANSIENT_APPROVE_RE.search(body) and _CALL_OUT_RE.search(body) \
                    and not _CLEAR_RE.search(body):
                mt = _TRANSIENT_APPROVE_RE.search(body)
                assert mt is not None  # guarded by the search() in the if above
                issues.append(AaExtIssue(
                    "erc7674-transient-approval-live-callout", path,
                    line + body.count("\n", 0, mt.start()), name,
                    f"{name} sets an ERC-7674 transient approval and then makes an "
                    "external call in the same function without clearing it; the "
                    "transient allowance lives until the end of the transaction, so "
                    "a reentrant callee can spend it — clear it before the call"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "aa-ext"
_META = {
    "erc7710-delegation-no-caveat": ("medium", "low"),
    "erc7484-module-no-attestation": ("medium", "low"),
    "erc7674-transient-approval-live-callout": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_aa_ext_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "low"))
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
        tool="aa-ext-scan", command="audit-core aa-ext-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
