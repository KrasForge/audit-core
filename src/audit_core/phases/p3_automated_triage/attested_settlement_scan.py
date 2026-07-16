"""Phase 3 - off-chain-attested reward-settlement (Merkle-distributor) pass.

Rewards accrued off-chain (points, staking yield, airdrop allocations) are
commonly settled on-chain by committing an off-chain-computed balance sheet as a
Merkle root and letting each earner ``claim`` against a proof. That settlement
surface has code-correctness failure shapes distinct from the incentive /
points-farming side (which stays manual review) and from generic Merkle proof
handling (encoding-scan row 9.8, which covers proof-domain collisions):

* a ``setMerkleRoot`` / ``updateRoot`` that swaps the live root with no
  timelock / delay lets whoever holds the setter retroactively dilute or
  redirect already-accrued balances — a claimer who was owed X against root R1
  is silently owed 0 (or someone else is owed it) the instant R2 lands;
* a ``claim(account, amount, proof)`` that pays ``msg.sender`` or an arbitrary
  ``to`` instead of the proof-committed ``account`` is a claim-on-behalf
  redirection — anyone can relay a valid proof and divert the payout;
* a claim that marks only ``(index)`` used, not ``(root, index)`` /
  ``(account, root)``, is replayable across a root update — the same leaf pays
  again under every new root;
* an unclaimed-funds sweep with no grace period / deadline can seize a still
  valid, not-yet-submitted claim.

Scoped to the attested-settlement / Merkle-distributor surface; a
correctly-built distributor (timelocked root, earner-bound payout,
root-scoped nullifier, deadline-gated sweep) stays quiet. Heuristic, folds
into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import strip_noncode

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# Only files that actually implement an attested-settlement / Merkle-distributor
# surface. Deliberately narrower than a bare `merkleProof` (generic Merkle usage
# is row 9.8) — we key on a *distribution root* / claimed-bitmap / attestation.
_SCOPE_RE = re.compile(
    r"merkleRoot|MerkleRoot|MerkleDistributor|claimedBitMap|distributionRoot"
    r"|rewardRoot|attestedRoot|AttestedSettlement|off-?chain[ -]?attest",
    re.IGNORECASE)

# A function that swaps the *live* settlement root.
_ROOT_SETTER_NAME_RE = re.compile(
    r"^(set|update|change|push|commit|post|submit).*root", re.IGNORECASE)
# Assignment to the live root lvalue (not a `pendingRoot` staging slot — the
# leading word boundary keeps `\broot\b` from matching inside `pendingRoot`).
_ROOT_ASSIGN_RE = re.compile(
    r"(merkleRoot|distributionRoot|rewardRoot|\broot\b|roots\s*\[[^\]]*\])\s*=")
# A timelock / delay / two-step-staging marker: its presence means the swap is
# not instantaneous, so it cannot retroactively rug an accrued balance.
_TIMELOCK_RE = re.compile(
    r"timelock|\bdelay\b|block\.timestamp|\bnow\b|\beta\b|pendingRoot"
    r"|effectiveAt|activationTime|queue|scheduled", re.IGNORECASE)

# A claim payout directed at the caller / an arbitrary recipient rather than the
# proof-committed earner. `transferFrom` is excluded (its first arg is `from`).
_PAYOUT_REDIRECT_RE = re.compile(
    r"(?:safeTransfer|transfer|_mint|mint)\s*\(\s*(msg\.sender|to|recipient)\b")
# The proof commits an `account` earner param (so a redirect is a real divert).
_ACCOUNT_PARAM_RE = re.compile(r"\baccount\b")
# A Merkle proof actually being verified in the claim.
_PROOF_VERIFY_RE = re.compile(
    r"MerkleProof|processProof|\bverify\b|verifyCalldata|verifyProof")

# A nullifier being written (leaf marked spent). Matches the bitmap/mapping
# write (one or more index dimensions) and the OZ-style `_setClaimed(...)`.
_NULLIFIER_WRITE_RE = re.compile(
    r"_?setClaimed\s*\(|claimed(?:BitMap)?\s*(?:\[[^\]]*\])+\s*[|^&]?=(?!=)")
# Whether the nullifier itself is scoped to the root — a nested mapping
# (`claimed[root][index]`) or a key that names the root — so a root update
# resets the bitmap instead of letting an old leaf replay.
_ROOT_SCOPED_NULLIFIER_RE = re.compile(
    r"claimed\s*\[[^\]]*\]\s*\["
    r"|claimed\s*\[[^\]]*(?:root|Root)[^\]]*\]"
    r"|_?setClaimed\s*\([^)]*(?:root|Root)")

# An unclaimed-funds sweep.
_SWEEP_NAME_RE = re.compile(
    r"sweep|recover|withdrawUnclaimed|reclaim|drain|rescue", re.IGNORECASE)
_TRANSFER_OUT_RE = re.compile(r"(?:safeTransfer|transfer)\s*\(")
# A grace / deadline gate before the sweep.
_DEADLINE_RE = re.compile(
    r"block\.timestamp|\bnow\b|deadline|endTime|gracePeriod|expiry"
    r"|claimWindow|claimDeadline|closesAt", re.IGNORECASE)


@dataclass(frozen=True)
class AttestedSettlementIssue:
    """An off-chain-attested reward-settlement exposure."""

    shape: str  # attested-root-swappable-no-timelock | attested-claim-redirect
    #             | attested-claim-replayable-nullifier | attested-sweep-no-deadline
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
        out.append((m.group(1), text[m.start():j + 1],
                    text.count("\n", 0, m.start()) + 1))
    return out


def find_attested_settlement_issues(
    sources: list[tuple[str, str]],
) -> list[AttestedSettlementIssue]:
    """Flag off-chain-attested reward-settlement hazards."""
    issues: list[AttestedSettlementIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _SCOPE_RE.search(text):
            continue

        bodies = _func_bodies(text)
        # A settlement root is mutable if some function swaps the live root —
        # that is what makes an index-only nullifier replayable.
        root_is_mutable = any(
            _ROOT_SETTER_NAME_RE.search(name) and _ROOT_ASSIGN_RE.search(body)
            for name, body, _ in bodies)

        for name, body, line in bodies:
            is_claim = "claim" in name.lower()

            # 1. Root swap with no timelock / delay → retroactive dilution /
            #    redirect of accrued balances.
            if _ROOT_SETTER_NAME_RE.search(name) \
                    and _ROOT_ASSIGN_RE.search(body) \
                    and not _TIMELOCK_RE.search(body):
                issues.append(AttestedSettlementIssue(
                    "attested-root-swappable-no-timelock", path, line,
                    f"function {name}",
                    f"{name} swaps the live settlement root with no timelock / "
                    "delay / two-step staging; whoever can reach it retroactively "
                    "dilutes or redirects already-accrued balances (a claim owed "
                    "against the old root is silently voided or reassigned). Stage "
                    "the new root behind a delay (pendingRoot + block.timestamp "
                    "activation) and gate the setter to governance"))

            # 2. Claim pays msg.sender / arbitrary `to` instead of the
            #    proof-committed `account` → claim-on-behalf redirection.
            if is_claim and _PROOF_VERIFY_RE.search(body) \
                    and _ACCOUNT_PARAM_RE.search(body) \
                    and _PAYOUT_REDIRECT_RE.search(body):
                mp = _PAYOUT_REDIRECT_RE.search(body)
                assert mp is not None  # guarded by the search() in the if above
                issues.append(AttestedSettlementIssue(
                    "attested-claim-redirect", path,
                    line + body.count("\n", 0, mp.start()),
                    f"pays {mp.group(1)}",
                    f"{name} verifies the proof over `account` but pays "
                    f"`{mp.group(1)}` instead of that proof-committed earner; "
                    "anyone can relay a valid proof and divert the payout "
                    "(claim-on-behalf redirection). Pay the committed `account`"))

            # 3. Nullifier keyed by (index) only, not (root, index) → the same
            #    leaf replays after every root update.
            if is_claim and root_is_mutable \
                    and _NULLIFIER_WRITE_RE.search(body) \
                    and not _ROOT_SCOPED_NULLIFIER_RE.search(body):
                mn = _NULLIFIER_WRITE_RE.search(body)
                assert mn is not None  # guarded by the search() in the if above
                issues.append(AttestedSettlementIssue(
                    "attested-claim-replayable-nullifier", path,
                    line + body.count("\n", 0, mn.start()),
                    "claimed[index] = true",
                    f"{name} marks the leaf spent by index alone, not scoped to "
                    "the root, while the settlement root is mutable; after a root "
                    "update the same (index) claims again (replay across roots). "
                    "Key the nullifier by (root, index) or (account, root)"))

            # 4. Unclaimed-funds sweep with no grace / deadline → seizes a still
            #    valid, not-yet-submitted claim.
            if _SWEEP_NAME_RE.search(name) and _TRANSFER_OUT_RE.search(body) \
                    and not _DEADLINE_RE.search(body):
                issues.append(AttestedSettlementIssue(
                    "attested-sweep-no-deadline", path, line,
                    f"function {name}",
                    f"{name} sweeps unclaimed funds out with no grace period / "
                    "deadline gate; it can seize a still-valid claim before its "
                    "earner submits (late-claimer rug). Require the claim window "
                    "to have closed (block.timestamp > deadline) before sweeping"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "attested-settlement"
_META = {
    "attested-root-swappable-no-timelock": ("high", "medium"),
    "attested-claim-redirect": ("high", "medium"),
    "attested-claim-replayable-nullifier": ("high", "medium"),
    "attested-sweep-no-deadline": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_attested_settlement_issues(sources):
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
        tool="attested-settlement-scan",
        command="audit-core attested-settlement-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
