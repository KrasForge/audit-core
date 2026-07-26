"""Phase 3 - Oracle and price-manipulation pass.

High-frequency, high-severity oracle bug classes Slither does not flag:

* a Chainlink answer consumed without staleness / validity checks (`stale-oracle`);
* a price derived from live AMM reserves or a pool balance, flash-loan
  manipulable (`spot-price`);
* a **pull-based** oracle (Pyth) read through `getPriceUnsafe` or without checking
  the confidence band / bounding the age (`pull-oracle-*`, bug class 4.11-4.12);
* a **pull-based** oracle `updatePriceFeeds` whose fee is not quoted via
  `getUpdateFee` or whose excess is not refunded, so the update griefs / reverts
  (`pull-oracle-update-fee-griefing`, bug class 4.13);
* a **pull-based** oracle whose signed `expo` scaling drops the sign, or whose
  per-publisher trust set (RedStone signers / API3 dAPI mapping) is assigned
  without access control (`pull-oracle-expo-mishandled`,
  `pull-oracle-publisher-trust-unbounded`, bug class 4.14);
* an **optimistic** (assert-and-dispute / UMA) oracle whose assertion result is
  read before it settles (`optimistic-oracle-unsettled-read`, bug class 4.15).

Source-level pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# A Chainlink price read consumed as a price. ``latestRoundData`` is the modern
# tuple read; ``latestAnswer`` is the deprecated scalar read that carries no
# updatedAt / answeredInRound, so it can never be staleness-guarded — a bare
# latestAnswer() used as a price is itself the bug and must still be flagged.
_LATEST_ROUND_RE = re.compile(r"\b(?:latestRoundData|latestAnswer)\s*\(")
# The fields / checks that make a Chainlink read safe.
# A staleness guard requires an actual *comparison* of updatedAt / answeredInRound
# (or a block.timestamp - updatedAt age check), not merely naming the tuple field —
# the latter is the extremely common Chainlink-staleness bug. (#1020)
_STALE_GUARD_RE = re.compile(
    r"block\.timestamp\s*-\s*\w*updatedAt\w*"      # block.timestamp - updatedAt
    r"|\w*updatedAt\w*\s*[<>]=?"                     # updatedAt <cmp>
    r"|[<>]=?\s*\w*updatedAt\w*"                     # <cmp> updatedAt
    r"|\w*answeredInRound\w*\s*[<>]=?"               # answeredInRound <cmp>
    r"|[<>]=?\s*\w*answeredInRound\w*"               # <cmp> answeredInRound
    r"|\bsequencerUptime\w*\s*[<>=!]=",             # sequencer-uptime comparison
    re.IGNORECASE)
# A positive / validity check on the answer. Two idioms are accepted (#1863):
#   * the classic positive assert   require(answer > 0) / require(basePrice >= 1);
#   * the modern custom-error guard  if (answer <= 0) revert BadPrice();  — also
#     ``< 1`` / ``== 0``, a ``{ revert; }`` block, and the return-on-bad-price
#     variant. IGNORECASE so casing (basePrice, Answer) never hides a real check.
_POSITIVE_ANSWER_RE = re.compile(
    r"require\s*\([^;]*\b\w*(?:answer|price|latestAnswer|roundData)\w*\s*"
    r"(?:>\s*0|>=?\s*1)"
    r"|\bif\s*\([^;{]*\b\w*(?:answer|price)\w*\s*(?:<=?|==)\s*(?:0|1)\b"
    r"[^;{]*\)\s*\{?\s*(?:revert|return|require)",
    re.IGNORECASE)
_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")


@dataclass(frozen=True)
class OracleIssue:
    """An oracle-safety exposure."""

    shape: str      # stale-oracle | spot-price | pull-oracle-unsafe-read
    #                 | pull-oracle-confidence-ignored | pull-oracle-nonatomic-update
    #                 | pull-oracle-update-fee-griefing | pull-oracle-expo-mishandled
    #                 | pull-oracle-publisher-trust-unbounded
    #                 | optimistic-oracle-unsettled-read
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


def _func_spans(text: str) -> list[tuple[str, str, int, int]]:
    """Every function's ``(name, body, body_start, header_line)``.

    ``body`` is the brace-delimited block, ``body_start`` its absolute offset in
    *text* so a detector can anchor a finding to the *offending read* — via
    ``_line_of(text, body_start + match.start())`` — rather than the function
    header (#1863); ``header_line`` is the 1-based line of the ``function``
    keyword (what ``_func_bodies`` returns).
    """
    out: list[tuple[str, str, int, int]] = []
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
        out.append((m.group(1), text[brace:j + 1], brace, _line_of(text, m.start())))
    return out


def _func_bodies(text: str) -> list[tuple[str, str, int]]:
    return [(name, body, line) for name, body, _start, line in _func_spans(text)]


def _func_sig_bodies(text: str) -> list[tuple[str, str, int]]:
    """Like ``_func_bodies`` but the returned text includes the function
    signature, so a modifier such as ``onlyOwner`` (which sits before the ``{``)
    is visible to a detector that reasons about access control."""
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


def find_stale_oracle(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag a Chainlink latestRoundData read with no staleness / validity checks."""
    issues: list[OracleIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        for name, body, start, _line in _func_spans(text):
            read = _LATEST_ROUND_RE.search(body)
            if not read:
                continue
            guarded = bool(_STALE_GUARD_RE.search(body)) and bool(
                _POSITIVE_ANSWER_RE.search(body))
            if guarded:
                continue
            issues.append(OracleIssue(
                "stale-oracle", path, _line_of(text, start + read.start()),
                f"function {name}",
                "Chainlink answer (latestRoundData / latestAnswer) consumed without "
                "staleness (updatedAt / answeredInRound) and positive-answer checks; "
                "a stale or negative price is used",
            ))
    return issues


# -- spot-price manipulation -------------------------------------------------

_SPOT_RE = re.compile(r"\.getReserves\s*\(")
_TWAP_GUARD_RE = re.compile(
    r"consult|twap|cumulativelast|price0cumulative|price1cumulative|observe|"
    r"latestRoundData", re.IGNORECASE)
_PRICE_NAME_RE = re.compile(r"price|rate|quote|value|worth", re.IGNORECASE)
# A balance actually divided into a ratio — a ``balanceOf(..)`` adjacent (within
# the same statement) to a ``/``. Requiring the division to *touch* a balance
# read, rather than a bare ``/`` anywhere in the body, is what makes the two
# balances a price rather than an unrelated quotient. (#1863)
_BALANCE_RATIO_RE = re.compile(
    r"balanceOf\s*\([^;{}]*\)[^;{}]*/|/[^;{}]*balanceOf\s*\(")


def find_spot_price(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag a price derived from live AMM reserves or pool balances, no TWAP."""
    issues: list[OracleIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        for name, body, start, _line in _func_spans(text):
            if _TWAP_GUARD_RE.search(body):
                continue
            reserves = _SPOT_RE.search(body)
            # Only flag a reserves read that is actually consumed as a price: a
            # price-y function name, or a division in the body (the r1/r0 ratio).
            # A bare getReserves used for a non-price check no longer fires. (#1863)
            if reserves and (_PRICE_NAME_RE.search(name) or "/" in body):
                issues.append(OracleIssue(
                    "spot-price", path, _line_of(text, start + reserves.start()),
                    f"function {name}",
                    "price derived from live getReserves without a TWAP or external "
                    "oracle; flash-loan manipulable",
                ))
            elif (_PRICE_NAME_RE.search(name) and body.count("balanceOf(") >= 2
                  and _BALANCE_RATIO_RE.search(body)):
                bal = re.search(r"balanceOf\s*\(", body)
                issues.append(OracleIssue(
                    "spot-price", path,
                    _line_of(text, start + (bal.start() if bal else 0)),
                    f"function {name}",
                    "price derived from live pool balances without a TWAP or "
                    "external oracle; flash-loan manipulable",
                ))
    return issues


# -- pull-based oracles (Pyth) — bug class 4.11-4.12 -------------------------

# Scope: only files that integrate a pull oracle carry these shapes, so a
# Chainlink-only or non-oracle contract can never trip them.
_PULL_SCOPE_RE = re.compile(
    r"\bIPyth\b|PythStructs|\bpyth\b|getPriceUnsafe|getEmaPrice|getPriceNoOlderThan"
    r"|updatePriceFeeds", re.IGNORECASE)
# The explicitly-unsafe reads (skip the publish-time staleness check entirely).
_PYTH_UNSAFE_RE = re.compile(r"\bget(?:Ema)?PriceUnsafe\s*\(")
# A plain price read (getPrice / getEmaPrice) — not the age-bounded NoOlderThan
# variant and not the Unsafe variant (both carry their own suffix). Anchored on
# the receiver: without one, a bare `getPrice(` matched a call to the contract's
# *own* already-safe helper, so a correct Pyth adapter was reported twice for
# reading its own guarded wrapper. Requiring `<recv>.` keeps the detector on
# reads of the Pyth contract itself. (#2637)
_PYTH_READ_RE = re.compile(r"\.\s*get(?:Ema)?Price\s*\(")
# The confidence band being consulted.
_PYTH_CONF_RE = re.compile(r"\.conf\b|\bconf\b")
# The freshness guards: a same-tx update, or an age-bounded read.
_PYTH_UPDATE_RE = re.compile(r"updatePriceFeeds\s*\(")
_PYTH_BOUNDED_RE = re.compile(r"get(?:Ema)?PriceNoOlderThan\s*\(")


def find_pull_oracle(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag Pyth pull-oracle reads that skip staleness / confidence / atomic update."""
    issues: list[OracleIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _PULL_SCOPE_RE.search(text):
            continue
        for name, body, line in _func_bodies(text):
            # The update-then-read must be atomic *in the reading function's own
            # flow*; a keeper updatePriceFeeds elsewhere in the file does not make
            # an unrelated consumer's read atomic. (#1022)
            body_updates = bool(_PYTH_UPDATE_RE.search(body)) or bool(
                _PYTH_BOUNDED_RE.search(body))
            # 4.11 — an explicitly unsafe read.
            if _PYTH_UNSAFE_RE.search(body):
                issues.append(OracleIssue(
                    "pull-oracle-unsafe-read", path, line, f"function {name}",
                    "Pyth price read via getPriceUnsafe (or getEmaPriceUnsafe); it "
                    "skips the publish-time staleness check, so an arbitrarily old "
                    "price is accepted — use getPriceNoOlderThan with a bounded age",
                ))
            # 4.11 — a plain read whose confidence band is ignored.
            elif _PYTH_READ_RE.search(body) and not _PYTH_CONF_RE.search(body):
                issues.append(OracleIssue(
                    "pull-oracle-confidence-ignored", path, line, f"function {name}",
                    "Pyth price consumed without checking the confidence interval "
                    "(price.conf); a wide / uncertain band is treated as an exact "
                    "price — reject or scale by conf relative to price",
                ))
            # 4.12 — a read with no atomic update / age bound anywhere in the file.
            if (_PYTH_UNSAFE_RE.search(body) or _PYTH_READ_RE.search(body)) \
                    and not body_updates:
                issues.append(OracleIssue(
                    "pull-oracle-nonatomic-update", path, line, f"function {name}",
                    "Pyth price read with no updatePriceFeeds in the same flow and no "
                    "age-bounded getPriceNoOlderThan; the update-then-read is "
                    "non-atomic, so a stale or attacker-chosen update is consumed",
                ))
    return issues


# -- pull-oracle update-fee griefing (Pyth) — bug class 4.13 -----------------

# A payable updatePriceFeeds call (the fee-carrying entry point);
# updatePriceFeedsIfNecessary is the same surface.
_PYTH_UPDATE_FEE_CALL_RE = re.compile(r"updatePriceFeeds(?:IfNecessary)?\s*[{(]")
# The exact fee being quoted from the update payload — the only correct source.
_GET_UPDATE_FEE_RE = re.compile(r"getUpdateFee\s*\(")
# The full msg.value forwarded to Pyth rather than the quoted fee.
_FORWARD_MSGVALUE_RE = re.compile(
    r"updatePriceFeeds(?:IfNecessary)?\s*\{\s*value\s*:\s*msg\.value\s*\}")
# The excess (msg.value - fee) being refunded to the caller.
_FEE_REFUND_RE = re.compile(
    r"\brefund"
    r"|msg\.sender\.call\s*\{\s*value\s*:"
    r"|payable\s*\([^)]*\)\s*\.\s*transfer\s*\("
    r"|\.transfer\s*\(\s*msg\.value\s*-"
    r"|sendValue\s*\("
    r"|msg\.value\s*-\s*fee",
    re.IGNORECASE)


def find_pull_oracle_fee(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag Pyth updatePriceFeeds fee / refund griefing (bug class 4.13)."""
    issues: list[OracleIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _PULL_SCOPE_RE.search(text):
            continue
        for name, body, line in _func_bodies(text):
            if not _PYTH_UPDATE_FEE_CALL_RE.search(body):
                continue
            # A — the fee is never quoted from the payload; a hardcoded or full
            # msg.value is forwarded, so an under-fee reverts (forcing a stale
            # read) and an over-fee is stranded. getUpdateFee is the exact fee.
            if not _GET_UPDATE_FEE_RE.search(body):
                issues.append(OracleIssue(
                    "pull-oracle-update-fee-griefing", path, line,
                    f"function {name}",
                    "Pyth updatePriceFeeds is called without quoting the required "
                    "fee via getUpdateFee; a wrong msg.value makes the update revert "
                    "(forcing a stale read) and any excess is stranded — quote the "
                    "fee with getUpdateFee and forward exactly that",
                ))
            # B — the fee is quoted but the full msg.value is forwarded with no
            # refund of the excess, so over-payment (or a sponsored/relayed value)
            # is lost and the sponsored update path can revert with no fallback.
            elif _FORWARD_MSGVALUE_RE.search(body) and not _FEE_REFUND_RE.search(body):
                issues.append(OracleIssue(
                    "pull-oracle-update-fee-griefing", path, line,
                    f"function {name}",
                    "Pyth updatePriceFeeds forwards the full msg.value and never "
                    "refunds the excess over getUpdateFee; over-payment is stranded "
                    "and the sponsored update path can revert with no fallback — "
                    "forward exactly the quoted fee and refund msg.value - fee",
                ))
    return issues


# -- pull-oracle exponent / publisher trust — bug class 4.14 -----------------

# Pyth's price.expo is a *signed* int32 (almost always negative); scaling that
# treats it as unsigned silently drops the sign and mis-scales the price.
_EXPO_UNSIGNED_CAST_RE = re.compile(r"uint\d*\s*\(\s*[^)]*\bexpo\b")
_POW10_RE = re.compile(r"10\s*\*\*")
# A sign-correct branch on the exponent (multiply vs divide by 10 ** |expo|).
_EXPO_SIGN_GUARD_RE = re.compile(
    r"\bexpo\s*<\s*(?:0|int)|\bexpo\s*>=?\s*(?:0|int)|\bexpo\s*>\s*(?:0|int)"
    r"|\bexpo\s*==\s*0|0\s*[<>]=?\s*\w*expo")


def find_pull_oracle_expo(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag Pyth signed-exponent scaling applied without sign handling (4.14)."""
    issues: list[OracleIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _PULL_SCOPE_RE.search(text):
            continue
        for name, body, line in _func_bodies(text):
            # An unsigned cast of expo feeding a 10 ** scale is the concrete bug.
            if not (_EXPO_UNSIGNED_CAST_RE.search(body) and _POW10_RE.search(body)):
                continue
            # Safe iff the sign of expo is branched on before scaling.
            if _EXPO_SIGN_GUARD_RE.search(body):
                continue
            issues.append(OracleIssue(
                "pull-oracle-expo-mishandled", path, line, f"function {name}",
                "Pyth price.expo (a signed int32, normally negative) is cast to an "
                "unsigned type and applied in a 10** scaling with no sign-correct "
                "branch (expo < 0); the exponent sign is dropped, so the price is "
                "mis-scaled by orders of magnitude — branch on expo's sign and "
                "multiply or divide by 10 ** abs(expo) accordingly",
            ))
    return issues


# RedStone authorised-signer sets and API3 dAPI / proxy mappings — the
# publisher-trust surface distinct from Pyth.
_PUBLISHER_SCOPE_RE = re.compile(
    r"authorisedSigners|uniqueSignersThreshold|getUniqueSignersThreshold"
    r"|getAuthorisedSignerIndex|\bRedStone|\bredstone|dapiName|\bdAPI\b"
    r"|readDataFeedWithDapiNameHash|readDataFeedWithId|\bApi3|\bapi3",
    re.IGNORECASE)
# The trust set being assigned: signer allow-list / unique-signer threshold, or
# the API3 dAPI-name / data-feed-id / proxy mapping.
# The bare `dapiName =` / `dataFeedId =` / `proxy =` alternatives carried no
# anchor tying the write to a *state* slot, so an ordinary local declaration
# (`bytes32 dataFeedId = id;`, `address proxy = proxies[dapi];` — the canonical
# API3 reader idiom) read as a publisher-trust assignment. Require the name to
# start the statement, i.e. no preceding type token. (#2640)
_TRUST_ASSIGN_RE = re.compile(
    r"authorisedSigners\s*\[[^\]]*\]\s*=(?!=)"
    r"|uniqueSignersThreshold\s*=(?!=)"
    r"|dapiNameToDataFeedId\s*\[[^\]]*\]\s*=(?!=)"
    r"|(?:^|[;{}])\s*(?:dapiName|dataFeedId|proxy)\s*=(?!=)"
    r"|setProxy\s*\(",
    re.IGNORECASE | re.MULTILINE)
# A read-only function cannot assign state at all, so it can never be a trust
# setter — the loop never filtered these, and every `view` API3 reader was
# reported as an unguarded publisher-trust setter. (#2640)
_VIEW_FN_RE = re.compile(r"\b(?:view|pure)\b")
# An access-control / verification guard on the setter (modifier or inline).
_TRUST_GUARD_RE = re.compile(
    r"onlyOwner|onlyRole|onlyGovernance|onlyAdmin|onlyManager|_checkOwner"
    r"|hasRole|require\s*\(\s*msg\.sender\s*==|msg\.sender\s*==\s*owner",
    re.IGNORECASE)


def find_pull_oracle_publisher_trust(
    sources: list[tuple[str, str]],
) -> list[OracleIssue]:
    """Flag RedStone/API3 publisher trust sets assigned without a guard (4.14)."""
    issues: list[OracleIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _PUBLISHER_SCOPE_RE.search(text):
            continue
        for name, body, line in _func_sig_bodies(text):
            # `body` here includes the signature, so the state-mutability keyword
            # is visible. (#2640)
            sig = body[:body.find("{")] if "{" in body else body
            if _VIEW_FN_RE.search(sig):
                continue
            if not _TRUST_ASSIGN_RE.search(body):
                continue
            if _TRUST_GUARD_RE.search(body):
                continue
            issues.append(OracleIssue(
                "pull-oracle-publisher-trust-unbounded", path, line,
                f"function {name}",
                "the pull-oracle publisher trust set (RedStone authorised signers / "
                "unique-signer threshold, or the API3 dAPI-name / proxy mapping) is "
                "assigned with no access-control or bound check; anyone can point "
                "the feed at an attacker-controlled signer set or dAPI — restrict "
                "the setter and require a minimum verified publisher threshold",
            ))
    return issues


# -- optimistic (assert-and-dispute) oracles (UMA) — bug class 4.15 ----------

_OO_SCOPE_RE = re.compile(
    r"OptimisticOracle|assertTruth\s*\(|getAssertionResult|assertionId"
    r"|assertionResolvedCallback", re.IGNORECASE)
_OO_READ_RE = re.compile(r"getAssertionResult\s*\(")
# Signals that the code settles / waits for settlement before trusting the result.
# NB: assertionResolvedCallback is UMA's *mandatory* callback — every integration
# implements it, so it is not a settlement signal and must not appear here, or the
# unsettled-read check never fires. (#1021)
_OO_SETTLED_RE = re.compile(
    r"settleAssertion\s*\(|settleAndGetAssertionResult\s*\(|\.settled\b"
    r"|expirationTime")


def find_optimistic_oracle(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """Flag a UMA assertion result read before it settles (or with no settlement)."""
    issues: list[OracleIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        if not _OO_SCOPE_RE.search(text):
            continue
        # file_settles searches all of *text*, which is a superset of every
        # body, so a per-body _OO_SETTLED_RE re-check would be redundant. (#1863)
        file_settles = bool(_OO_SETTLED_RE.search(text))
        for name, body, line in _func_bodies(text):
            if _OO_READ_RE.search(body) and not file_settles:
                issues.append(OracleIssue(
                    "optimistic-oracle-unsettled-read", path, line,
                    f"function {name}",
                    "UMA optimistic-oracle assertion result read (getAssertionResult) "
                    "with no settlement or liveness check anywhere; an unsettled or "
                    "disputed assertion is treated as resolved — only trust it after "
                    "the liveness window closes undisputed (settleAndGetAssertionResult)",
                ))
    return issues


def find_oracle_issues(sources: list[tuple[str, str]]) -> list[OracleIssue]:
    """All oracle detectors combined."""
    return (find_stale_oracle(sources) + find_spot_price(sources)
            + find_pull_oracle(sources) + find_pull_oracle_fee(sources)
            + find_pull_oracle_expo(sources)
            + find_pull_oracle_publisher_trust(sources)
            + find_optimistic_oracle(sources))


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_DASP = "oracle-manipulation"
# The pull-oracle fee / exponent / publisher-trust shapes (4.13-4.14) map to the
# price-manipulation category; the rest stay under oracle-manipulation.
_CATEGORY = {
    "pull-oracle-update-fee-griefing": "price-manipulation",
    "pull-oracle-expo-mishandled": "price-manipulation",
    "pull-oracle-publisher-trust-unbounded": "price-manipulation",
}
# Per-shape (severity, confidence). Chainlink / spot keep their original
# high / medium; the pull and optimistic shapes are calibrated to their signal.
_META = {
    "stale-oracle": ("high", "medium"),
    "spot-price": ("high", "medium"),
    "pull-oracle-unsafe-read": ("high", "medium"),
    "pull-oracle-confidence-ignored": ("medium", "medium"),
    "pull-oracle-nonatomic-update": ("medium", "low"),
    "pull-oracle-update-fee-griefing": ("medium", "medium"),
    "pull-oracle-expo-mishandled": ("high", "medium"),
    "pull-oracle-publisher-trust-unbounded": ("medium", "low"),
    "optimistic-oracle-unsettled-read": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_oracle_issues(sources):
        sev, conf = _META.get(issue.shape, ("high", "medium"))
        tag = _CATEGORY.get(issue.shape, _DASP)
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{tag}] {issue.rationale}", confidence=conf))
    return out


def build_run(findings: list[StaticAnalysisFinding]) -> StaticAnalysisRun:
    return StaticAnalysisRun(
        tool="oracle-scan", command="audit-core oracle-scan",
        pathFilters=[], findings=findings)


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(build_run(findings)))
    data["runs"] = runs
    return data
