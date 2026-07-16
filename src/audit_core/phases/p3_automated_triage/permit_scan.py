"""Phase 3 - Permit2 + EIP-2612 permit safety pass.

`permit`-family signatures are relayable bearer instruments: a holder signs an
EIP-712 message and *anyone* can submit it. That property gives the family a bug
surface distinct from a self-submitted call, and distinct from ERC-3009
(`transferWithAuthorization`, handled by `erc3009-scan`):

* a Permit2 `ISignatureTransfer` implementation (`permitTransferFrom` /
  `permitWitnessTransferFrom`) that never consumes its *unordered* nonce lets a
  signed transfer be replayed;
* a Permit2 `permitWitnessTransferFrom` that never binds the `witness` type/data
  into the signed digest lets the signature authorize an action the signer never
  agreed to (the witness is the extra intent the caller is supposed to enforce);
* a Permit2 `IAllowanceTransfer` `permit` (the struct-taking form) that consumes
  the allowance without honouring `expiration` turns a time-boxed allowance into a
  standing, effectively unlimited one;
* an EIP-2612 integrator that submits a user's `IERC20Permit.permit(...)` and then
  acts on it in the same function, with no `try/catch` (and no allowance
  pre-check), is front-runnable — an attacker relays the same signed permit first,
  consumes the nonce, and the integrator's own `permit` reverts, failing every
  bundled deposit (a griefing DoS; distinct from a *missing* deadline, class 9.4).

Scoped to files that reference the permit surface. Heuristic, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

_SCOPE_RE = re.compile(
    r"Permit2|permitTransferFrom|permitWitnessTransferFrom|ISignatureTransfer"
    r"|IAllowanceTransfer|PermitSingle|PermitBatch|PermitDetails|IERC20Permit"
    r"|EIP-?2612|ERC-?2612|permitAndCall|\.\s*permit\s*\(")

# Permit2 SignatureTransfer implementation entry points.
_SIG_IMPL_FN = ("permitTransferFrom", "permitWitnessTransferFrom")

# The unordered nonce being consumed in a SignatureTransfer implementation.
_NONCE_CONSUME_RE = re.compile(
    r"_useUnorderedNonce|nonceBitmap|_useNonce|_useCheckedNonce"
    r"|usedNonces|nonces\s*\[|bitmap")

# The witness being bound (used) inside the function body.
_WITNESS_RE = re.compile(r"\bwitness\b")

# The AllowanceTransfer expiration being honoured inside the function body.
_EXPIRATION_RE = re.compile(r"\bexpiration\b")

# An AllowanceTransfer `permit` takes a PermitSingle/PermitBatch struct — this is
# what tells it apart from an EIP-2612 `permit(owner,spender,value,deadline,…)`.
_ALLOWANCE_PERMIT_SIG_RE = re.compile(
    r"PermitSingle|PermitBatch|PermitDetails|IAllowanceTransfer")

# A real try/catch around the relayed permit. Whole word — "try" inside
# entryPoint / registry / retry must not suppress the detector. (mirrors #1071)
_TRY_RE = re.compile(r"\btry\b")

# An allowance pre-check makes a front-run permit non-fatal (the integrator can
# skip the permit if the allowance is already in place), so it stays quiet.
_ALLOWANCE_PRECHECK_RE = re.compile(r"\.\s*allowance\s*\(")

# A method call to `.permit(` (leading dot = a call, not a definition).
_PERMIT_CALL_RE = re.compile(r"\.\s*permit\s*\(")

# EIP-2612 permit args carry a `deadline` and `v, r, s`; Permit2's struct-taking
# permit (owner, permitSingle, signature) does not. Distinguishes the two calls.
_EIP2612_ARGS_RE = re.compile(r"\bv\s*,\s*r\s*,\s*s\b|\bdeadline\b")


@dataclass(frozen=True)
class PermitIssue:
    """A Permit2 / EIP-2612 permit exposure."""

    shape: str  # permit2-sigtransfer-nonce-not-consumed | permit2-witness-unbound
    #             | permit2-allowance-expiration-ignored | permit-frontrun-dos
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


def _matching_paren(text: str, open_idx: int) -> int:
    depth = 0
    for j in range(open_idx, len(text)):
        if text[j] == "(":
            depth += 1
        elif text[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return len(text) - 1


def find_permit_issues(sources: list[tuple[str, str]]) -> list[PermitIssue]:
    """Flag Permit2 / EIP-2612 permit hazards."""
    issues: list[PermitIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _SCOPE_RE.search(text):
            continue

        for name, body, line in _func_bodies(text):
            inner = body[body.find("{"):]

            # 9.30 — EIP-2612 permit(...)-then-act with no try/catch (and no
            # allowance pre-check) → front-run griefing DoS.
            if name not in _SIG_IMPL_FN and not _TRY_RE.search(body) \
                    and not _ALLOWANCE_PRECHECK_RE.search(body):
                for mc in _PERMIT_CALL_RE.finditer(body):
                    open_idx = mc.end() - 1
                    close = _matching_paren(body, open_idx)
                    if not _EIP2612_ARGS_RE.search(body[open_idx + 1:close]):
                        continue  # a Permit2 struct-taking permit, not EIP-2612
                    semi = body.find(";", close)
                    # a following statement = the "act" of permit-then-act
                    if semi == -1 or ";" not in body[semi + 1:]:
                        continue
                    issues.append(PermitIssue(
                        "permit-frontrun-dos", path,
                        line + body.count("\n", 0, mc.start()),
                        "permit(...)",
                        f"{name} submits a user's EIP-2612 `permit` and then acts "
                        "on it in the same call, with no try/catch — anyone can "
                        "relay that signed permit, so an attacker front-runs it, "
                        "consumes the nonce, and this permit reverts, failing the "
                        "whole tx (griefing DoS). Wrap the permit in try/catch or "
                        "gate it on an allowance pre-check"))
                    break  # one front-run finding per function

            # 9.10 — SignatureTransfer implementation doesn't consume the
            # unordered nonce → the signed transfer is replayable.
            if name in _SIG_IMPL_FN and not _NONCE_CONSUME_RE.search(inner):
                issues.append(PermitIssue(
                    "permit2-sigtransfer-nonce-not-consumed", path, line,
                    f"function {name}",
                    f"{name} does not consume the Permit2 unordered nonce "
                    "(no nonceBitmap / _useUnorderedNonce); the signed "
                    "SignatureTransfer can be replayed — flip the nonce bit "
                    "before transferring, and enforce the signed "
                    "spender/amount/deadline"))

            # 9.12 — permitWitnessTransferFrom never binds the witness.
            if name == "permitWitnessTransferFrom" and not _WITNESS_RE.search(inner):
                issues.append(PermitIssue(
                    "permit2-witness-unbound", path, line,
                    f"function {name}",
                    f"{name} never binds the `witness` into the signed digest; "
                    "the signature authorizes an action the signer never agreed "
                    "to — hash the witness (with its witnessTypeString) into the "
                    "EIP-712 struct hash that is verified"))

            # 9.11 — AllowanceTransfer permit ignores expiration → a standing,
            # effectively unlimited allowance.
            if name == "permit" and _ALLOWANCE_PERMIT_SIG_RE.search(body) \
                    and not _EXPIRATION_RE.search(inner):
                issues.append(PermitIssue(
                    "permit2-allowance-expiration-ignored", path, line,
                    f"function {name}",
                    f"{name} sets a Permit2 allowance without honouring the signed "
                    "`expiration`; the time-boxed allowance becomes a standing one "
                    "— store and enforce PermitDetails.expiration (and consume the "
                    "ordered nonce)"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "permit"
_META = {
    "permit2-sigtransfer-nonce-not-consumed": ("high", "medium"),
    "permit2-witness-unbound": ("high", "medium"),
    "permit2-allowance-expiration-ignored": ("medium", "medium"),
    "permit-frontrun-dos": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_permit_issues(sources):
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
        tool="permit-scan", command="audit-core permit-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
