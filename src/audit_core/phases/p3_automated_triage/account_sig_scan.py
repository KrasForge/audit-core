"""Phase 3 - ERC-6492 / ERC-7739 smart-account signature-validation pass.

Smart-account signatures need two guarantees that a raw ``ecrecover`` flow doesn't:

* **ERC-7739** — a contract's ERC-1271 ``isValidSignature`` must bind the signature
  to *this account* (its own domain / ``address(this)``), or the same signed digest
  is valid on every account that shares the signer — cross-account replay. The
  defensive-rehash (``TypedDataSign`` / ``PersonalSign``) pattern rebinds it;
* **ERC-6492** — a verifier that validates *another* contract's signature must
  handle the ``0x6492…`` wrapper so a signature from a *counterfactual*
  (not-yet-deployed) smart account still validates, using the reverting universal
  validator rather than deploying as a live side effect.

This pass flags an ``isValidSignature`` that recovers over the raw hash with no
account-domain binding, and an external contract-signature check with no ERC-6492
support. Scoped to files that implement or consume smart-account signatures.
Heuristic, low-confidence, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Scope: the file implements ERC-1271, or references the 6492 / 7739 surface.
_SCOPE_RE = re.compile(
    r"function\s+isValidSignature|ERC-?6492|ERC-?7739|0x6492|TypedDataSign"
    r"|PersonalSign")

# A signature recovery / check over some hash.
_RECOVER_RE = re.compile(
    r"\becrecover\s*\(|\.recover\s*\(|ECDSA\.recover|SignatureChecker"
    r"|recoverSigner|tryRecover")

# Account-domain binding that defeats cross-account replay (ERC-7739 / EIP-712
# domain that includes this contract).
_DOMAIN_BIND_RE = re.compile(
    r"_hashTypedDataV4|hashTypedData|_domainSeparator|DOMAIN_SEPARATOR"
    r"|domainSeparator|address\s*\(\s*this\s*\)|TypedDataSign|PersonalSign"
    r"|block\.chainid")

# An external contract-signature check (validating some *other* address's sig).
_EXT_1271_RE = re.compile(
    r"SignatureChecker\.isValidSignatureNow\s*\(|IERC1271\s*\([^)]*\)"
    r"\.isValidSignature\s*\(|\.isValidSignature\s*\(")

# ERC-6492 support markers.
_ERC6492_RE = re.compile(
    r"0x6492|erc6492|ERC6492|isValidSignatureNowAllowSideEffects"
    r"|UniversalSigValidator|ValidateSigOffchain")

# Counterfactual-account context: the 6492 gap only matters where the signer may
# be an undeployed smart account.
_CF_RE = re.compile(
    r"initCode|EntryPoint|createAccount|counterfactual|predeploy"
    r"|ERC-?4337|IAccount\b|smart[- ]?account", re.IGNORECASE)


@dataclass(frozen=True)
class AccountSigIssue:
    """A smart-account signature-validation exposure."""

    shape: str  # sig-7739-cross-account-replay | sig-6492-counterfactual-unsupported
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


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    out: list[tuple[str, str, int]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        sig = text[m.start():brace]
        out.append((m.group(1), sig + text[brace:j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


def find_account_sig_issues(
    sources: list[tuple[str, str]],
) -> list[AccountSigIssue]:
    """Flag ERC-6492 / ERC-7739 smart-account signature hazards."""
    issues: list[AccountSigIssue] = []
    for path, raw in sources:
        # Strip comments (but KEEP string literals) before matching. Blanking
        # comments stops a token parked in a comment from either faking
        # account-domain binding (e.g. "address(this)" / "DOMAIN_SEPARATOR" /
        # "block.chainid" in a comment suppressing the 7739 replay finding) or
        # fabricating the ".recover(" recovery signal. String literals are kept
        # (strings=False) because the ERC-7739 defensive rehash passes its
        # EIP-712 type descriptor ("TypedDataSign(...)" / "PersonalSign(...)") as
        # a *string argument*, and _DOMAIN_BIND_RE / _SCOPE_RE key off those
        # TypedDataSign/PersonalSign markers — blanking the literal would erase
        # the very binding evidence and fake a cross-account-replay finding.
        # Consistent with encoding_scan / signature_replay, which read type
        # strings the same way. Offsets are preserved, so lines stay correct.
        text = strip_noncode(raw, strings=False)
        if not (_SCOPE_RE.search(text) or _EXT_1271_RE.search(text)):
            continue
        implements_1271 = "function isValidSignature" in text
        counterfactual = bool(_CF_RE.search(text))

        for name, body, line in _func_bodies(text):
            # 1. ERC-1271 impl recovers over the raw hash with no account binding.
            if name == "isValidSignature" and _RECOVER_RE.search(body) \
                    and not _DOMAIN_BIND_RE.search(body):
                issues.append(AccountSigIssue(
                    "sig-7739-cross-account-replay", path, line,
                    f"function {name}",
                    f"{name} validates the signature over the raw hash without "
                    "binding it to this account's domain (address(this) / EIP-712 "
                    "domain / ERC-7739 nested TypedDataSign); the same signature is "
                    "valid on every account that shares the signer — cross-account "
                    "replay. Rebind the hash to this account before recovery"))

            # 2. External contract-signature check with no ERC-6492 support: a
            #    counterfactual (undeployed) smart-account signer cannot validate.
            #    Only in a counterfactual-account context, and when this file is
            #    not itself the 1271 implementer.
            if not implements_1271 and counterfactual \
                    and _EXT_1271_RE.search(body) \
                    and not _ERC6492_RE.search(text):
                me = _EXT_1271_RE.search(body)
                assert me is not None  # guarded by the search() in the if above
                issues.append(AccountSigIssue(
                    "sig-6492-counterfactual-unsupported", path,
                    line + body.count("\n", 0, me.start()), me.group(0).strip(),
                    f"{name} validates a contract signature via ERC-1271 with no "
                    "ERC-6492 support; a signature from a counterfactual "
                    "(not-yet-deployed) smart account cannot be validated — use the "
                    "ERC-6492 universal validator for undeployed signers"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "smart-account-sig"
_META = {
    "sig-7739-cross-account-replay": ("medium", "low"),
    "sig-6492-counterfactual-unsupported": ("low", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_account_sig_issues(sources):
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
        tool="account-sig-scan", command="audit-core account-sig-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
