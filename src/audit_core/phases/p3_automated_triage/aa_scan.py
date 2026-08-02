"""Phase 3 - ERC-4337 account-abstraction depth pass.

Smart accounts and paymasters have a validation/execution split enforced by the
``EntryPoint`` singleton, plus off-chain simulation rules (ERC-7562) that bound
what validation may touch. Several mistakes are cheap to flag from source:

* an account/paymaster entry point (``validateUserOp`` / ``validatePaymasterUserOp``
  / ``execute`` / ``postOp``) that does not restrict the caller to the
  ``EntryPoint`` (``_requireFromEntryPoint`` / ``msg.sender == entryPoint``) —
  anyone can call it directly and drain the account or bypass validation;
* a paymaster that sponsors a user-op with no spend limit / allowlist, letting
  any user drain its deposit and stake;
* validation code that reads banned environment state (``block.timestamp``,
  ``block.number``, ``blockhash``, ``gasleft``) — a storage-access-rule
  violation that gets the paymaster/account throttled or the op dropped;
* an account factory whose CREATE2 salt is not bound to a signature, so the
  counterfactual address can be squatted / front-run;
* an unchecked signature aggregator returned from validation;
* a signature-aggregator validation gap (taxonomy 17.5, ``aa-validation``): a
  ``validateUserOp`` that trusts an aggregator/authorizer never pinned to an
  expected/allowlisted value, or an aggregator whose ``validateSignatures`` is
  missing or fails to verify every UserOp in the batch — an aggregated signature
  accepted with no per-UserOp check.

Scoped to 4337 files (those referencing EntryPoint / UserOperation /
validateUserOp / IPaymaster / IAccount). Heuristic, folds into triage. This is
the deep suite; the lighter ``erc_compliance`` check is left untouched.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

_AA_RE = re.compile(
    r"ERC-?4337|\bEntryPoint\b|UserOperation|PackedUserOperation|validateUserOp"
    r"|validatePaymasterUserOp|IPaymaster|IAccount\b|BaseAccount"
    r"|_requireFromEntryPoint|IAggregator")

# Caller-is-EntryPoint guard. A bare require(msg.sender == …) against any address
# is NOT an EntryPoint check — the comparison must reference the EntryPoint. (#1072)
_ENTRYPOINT_GUARD_RE = re.compile(
    r"_requireFromEntryPoint|onlyEntryPoint"
    r"|msg\.sender\s*==\s*(?:address\s*\(\s*)?(?:entryPoint|"
    r"_?entryPoint|ENTRY_POINT|_entryPoint\(\))")
_ENTRY_FN_NAMES = (
    "validateUserOp", "validatePaymasterUserOp", "postOp", "executeUserOp",
    "execute", "executeBatch")
# A real per-user spend / allowlist / budget gate inside a paymaster validation
# body. NOT a bare require( / > / < / revert — the canonical unbounded
# VerifyingPaymaster always has a require(sig…)/validUntil> compare, so gating on
# those suppressed the very case this detector targets. (#1024) The bare words
# ``budget`` / ``limit`` are likewise excluded: an unrelated local ``limit`` /
# ``budget`` mention is not a spend gate and was wrongly suppressing
# paymaster-drain. Real gates read as ``spendingCap`` / ``dailyLimit`` / ``perUser``
# (or a ``maxCost`` bound / allowlist), which stay below.
_SPONSOR_GATE_RE = re.compile(
    r"allowlist|allowList|whitelist|isAllowed|sponsor(?:ed|ship)?"
    r"|maxCost\s*<=|<=\s*maxCost|spendingCap|dailyLimit"
    r"|perUser")
# The canonical eth-infinitism layout splits paymaster validation into an
# EntryPoint-gated external wrapper ``validatePaymasterUserOp`` that immediately
# dispatches to the internal ``_validatePaymasterUserOp`` holding the actual
# sponsorship policy. Keying paymaster-drain on the exact external name fired on
# every BasePaymaster wrapper (which decides nothing) while never examining the
# internal impl where an unbounded sponsorship actually lives, so the check now
# normalises the leading underscore and skips a pure-dispatch wrapper. (#2611)
_PAYMASTER_DISPATCH_RE = re.compile(r"\b_validatePaymasterUserOp\s*\(")
# Banned environment reads during validation (ERC-7562).
_BANNED_ENV_RE = re.compile(
    r"block\.timestamp|block\.number|block\.prevrandao|block\.coinbase"
    r"|\bblockhash\s*\(|\bgasleft\s*\(|block\.difficulty|block\.basefee")
# CREATE2 deployment in a factory.
_CREATE2_RE = re.compile(r"\bcreate2\b|Create2\.|new\s+\w+\{\s*salt")
_SIG_BIND_RE = re.compile(
    r"require\s*\(|ecrecover|isValidSignature|SignatureChecker|_validateSignature")
# Aggregator handling.
_AGGREGATOR_RE = re.compile(r"\bIAggregator\b|\baggregator\b|aggregateSignatures")
# Signature-aggregator *validation* (taxonomy 17.5, bug class aa-validation). An
# account trusts an aggregator only if it pins the aggregator to an expected /
# allowlisted value, and the aggregator itself must verify every UserOp in the
# batch. Reference to the aggregator surfaced by validation (the authorizer field
# of validationData, or an IAggregator address).
_AGG_REF_RE = re.compile(r"\bIAggregator\b|\baggregator\b|\bauthorizer\b",
                         re.IGNORECASE)
# The aggregator is pinned to an expected / allowlisted value before it is trusted.
_AGG_PIN_RE = re.compile(
    r"expectedAggregator|trustedAggregator|allowedAggregator|aggregatorAllowlist"
    r"|isTrustedAggregator|_checkAggregator|aggregator\s*==|==\s*aggregator"
    r"|allowlist\s*\[\s*aggregator|whitelist\s*\[\s*aggregator", re.IGNORECASE)
# This file is itself a signature aggregator (implements IAggregator).
_IS_AGGREGATOR_RE = re.compile(
    r"is\s+IAggregator\b|contract\s+\w*Aggregator\b|aggregateSignatures")
# A per-UserOp signature check performed inside the aggregator. Aggregate
# schemes verify the whole batch with a single pairing / multi-verify call
# instead of a per-op ECDSA recover or EIP-1271 call, so requiring only the
# ECDSA/1271-flavoured tokens reported the canonical eth-infinitism
# BLSSignatureAggregator (``BLSOpen.verifyMultiple``) as verifying nothing —
# a false alarm on the reference implementation. (#2766)
_SIG_VERIFY_RE = re.compile(
    r"ecrecover|isValidSignature|SignatureChecker|_validateSignature|\.recover\s*\("
    r"|verifyMultiple|verifyAggregate|pairing|BLSOpen|\bverify\w*\s*\(",
    re.IGNORECASE)
# Iteration over the UserOp batch.
_BATCH_LOOP_RE = re.compile(r"\bfor\s*\(")
_VALIDATE_SIGS_RE = re.compile(r"\bfunction\s+validateSignatures\s*\(")


@dataclass(frozen=True)
class AaIssue:
    """An ERC-4337 account-abstraction exposure."""

    shape: str  # missing-entrypoint-check | paymaster-drain
    #             | validation-storage-access | initcode-frontrun
    #             | aggregator-unchecked | aggregator-not-pinned
    #             | aggregate-batch-unverified | aggregate-verify-missing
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


def find_aa_issues(sources: list[tuple[str, str]]) -> list[AaIssue]:
    """Flag ERC-4337 account/paymaster hazards in AA files."""
    issues: list[AaIssue] = []
    for path, raw in sources:
        # Strip comments + string literals before matching so a keyword parked in
        # a comment can neither fake a guard (e.g. "msg.sender == entryPoint" in a
        # comment suppressing missing-entrypoint-check) nor fake a banned-env read,
        # and a "}" inside a string literal cannot truncate a brace-matched body.
        # Offsets are preserved, so every reported line stays correct.
        text = strip_noncode(raw)
        if not _AA_RE.search(text):
            continue

        for name, body, line in _func_bodies(text):
            # 1. Entry point not restricted to the EntryPoint singleton.
            if name in _ENTRY_FN_NAMES and not _ENTRYPOINT_GUARD_RE.search(body):
                issues.append(AaIssue(
                    "missing-entrypoint-check", path, line,
                    f"function {name}",
                    f"{name} does not restrict the caller to the EntryPoint "
                    "(_requireFromEntryPoint / msg.sender == entryPoint); a "
                    "direct caller can bypass validation, drain the account, or "
                    "consume the paymaster deposit"))

            # 2. Paymaster sponsors with no spend limit / allowlist. Either half
            #    of the wrapper/impl pair can carry the policy, so match on the
            #    underscore-normalised name; an external wrapper that only
            #    dispatches to ``_validatePaymasterUserOp`` is not the decision
            #    point and is left to that body's own verdict. (#2611)
            if name.lstrip("_") == "validatePaymasterUserOp" \
                    and not _SPONSOR_GATE_RE.search(body) \
                    and not (not name.startswith("_")
                             and _PAYMASTER_DISPATCH_RE.search(body)):
                issues.append(AaIssue(
                    "paymaster-drain", path, line, f"function {name}",
                    f"{name} sponsors the user-op unconditionally, with no spend "
                    "limit, allowlist, or sponsorship check. Any user can drain "
                    "the paymaster's EntryPoint deposit and stake"))

            # 3. Validation reads banned environment state.
            if name in ("validateUserOp", "validatePaymasterUserOp"):
                mb = _BANNED_ENV_RE.search(body)
                if mb:
                    issues.append(AaIssue(
                        "validation-storage-access", path,
                        line + body.count("\n", 0, mb.start()),
                        mb.group(0).strip(),
                        f"{name} reads environment state ({mb.group(0)}) during "
                        "validation; ERC-7562 bans block/time/gas opcodes in the "
                        "validation phase, so bundlers will throttle or drop the "
                        "op"))

            # 5. Aggregator returned from validation without a check.
            if name == "validateUserOp" and _AGGREGATOR_RE.search(body) \
                    and not _SIG_BIND_RE.search(body):
                ma = _AGGREGATOR_RE.search(body)
                assert ma is not None  # guarded by the search() in the if above
                issues.append(AaIssue(
                    "aggregator-unchecked", path,
                    line + body.count("\n", 0, ma.start()),
                    ma.group(0).strip(),
                    f"{name} returns / uses a signature aggregator without "
                    "validating the signature; a trusted aggregator must be "
                    "pinned and its signatures verified or an attacker can "
                    "supply a malicious aggregator"))

            # 6. validateUserOp surfaces an aggregator/authorizer that is never
            #    checked against an expected / allowlisted aggregator (17.5).
            if name == "validateUserOp" and _AGG_REF_RE.search(body) \
                    and not _AGG_PIN_RE.search(body):
                mp = _AGG_REF_RE.search(body)
                assert mp is not None  # guarded by the search() in the if above
                issues.append(AaIssue(
                    "aggregator-not-pinned", path,
                    line + body.count("\n", 0, mp.start()),
                    mp.group(0).strip(),
                    f"{name} returns / trusts a signature aggregator "
                    "(authorizer) that is never checked against an expected "
                    "aggregator or allowlist; the EntryPoint will accept "
                    "signatures verified by any aggregator the caller names, so "
                    "an attacker points validation at a malicious aggregator and "
                    "bypasses signature verification"))

            # 7. The aggregator's per-UserOp verification (validateSignatures)
            #    exists but does not iterate over / verify every op in the batch.
            #    The two halves are reported separately: the rationale used to
            #    assert both were missing even when only one was, misdescribing
            #    the bug for the auditor who has to confirm it. (#2766)
            if name == "validateSignatures":
                no_loop = _BATCH_LOOP_RE.search(body) is None
                no_verify = _SIG_VERIFY_RE.search(body) is None
                if no_loop and no_verify:
                    gap = ("it has neither a loop over the ops nor a signature "
                           "check (ecrecover / isValidSignature / an aggregate "
                           "pairing verification)")
                elif no_loop:
                    gap = "it verifies without looping over every op in the batch"
                elif no_verify:
                    gap = ("it loops over the ops but performs no signature "
                           "check (ecrecover / isValidSignature / an aggregate "
                           "pairing verification)")
                else:
                    gap = ""
                if gap:
                    issues.append(AaIssue(
                        "aggregate-batch-unverified", path, line,
                        f"function {name}",
                        f"{name} does not verify every UserOp in the batch: "
                        f"{gap}. An aggregated signature is accepted while "
                        "individual UserOps go unverified, letting a forged op "
                        "ride along in the bundle"))

        # 8. A signature aggregator that omits validateSignatures entirely — the
        #    EntryPoint-facing per-UserOp verification hook is missing (17.5).
        if _IS_AGGREGATOR_RE.search(text) and not _VALIDATE_SIGS_RE.search(text):
            mi = _IS_AGGREGATOR_RE.search(text)
            assert mi is not None  # guarded by the search() in the if above
            issues.append(AaIssue(
                "aggregate-verify-missing", path, _line_of(text, mi.start()),
                mi.group(0).strip(),
                "signature aggregator does not implement validateSignatures; the "
                "EntryPoint has no per-UserOp verification hook to call, so an "
                "aggregated signature is trusted with no on-chain check of the "
                "individual UserOps in the batch"))

        # 4. Account factory CREATE2 salt not bound to a signature.
        if _CREATE2_RE.search(text) and re.search(r"\bcreateAccount\b", text):
            for name, body, line in _func_bodies(text):
                if name == "createAccount" and _CREATE2_RE.search(body) \
                        and not _SIG_BIND_RE.search(body):
                    mc = _CREATE2_RE.search(body)
                    assert mc is not None  # guarded by the search() in the if above
                    issues.append(AaIssue(
                        "initcode-frontrun", path,
                        line + body.count("\n", 0, mc.start()),
                        mc.group(0).strip(),
                        "createAccount deploys with a CREATE2 salt not bound to "
                        "a validated signature; the counterfactual account "
                        "address can be squatted or the initCode front-run to "
                        "seize the account"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc4337-aa"
_META = {
    "missing-entrypoint-check": ("high", "medium"),
    "paymaster-drain": ("high", "low"),
    "validation-storage-access": ("medium", "medium"),
    "initcode-frontrun": ("medium", "low"),
    "aggregator-unchecked": ("medium", "low"),
    "aggregator-not-pinned": ("high", "low"),
    "aggregate-batch-unverified": ("medium", "low"),
    "aggregate-verify-missing": ("high", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_aa_issues(sources):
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
        tool="aa-scan", command="audit-core aa-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
