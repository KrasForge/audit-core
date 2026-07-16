"""Phase 3 - Chainlink VRF integration-misuse pass.

``randomness_scan`` flags *block-derived* entropy (``block.prevrandao``,
``blockhash``, a modulo of block data) and even recommends "use a VRF" — but it
never checks the VRF is wired up *correctly*. Verifiable randomness has its own
integration bugs, and they are silent because the value still "looks random":

* **Unauthenticated callback.** The VRF coordinator delivers the result by
  calling the consumer's ``fulfillRandomWords`` / ``rawFulfillRandomWords`` /
  ``fulfillRandomness``. Chainlink's ``VRFConsumerBaseV2`` / ``…V2Plus`` base
  gates that entry on ``msg.sender == vrfCoordinator``. A hand-rolled callback
  that is ``external`` / ``public``, does **not** inherit the base, and carries
  no coordinator check lets *anyone* call it with attacker-chosen "random"
  words — a total break of the randomness.
* **Unbound request id.** A callback that discards its ``requestId`` (leaves the
  parameter unnamed, or never references it) does not bind the fulfillment to a
  specific pending request, so a duplicate or stale fulfillment is applied
  blindly.

Source-level, folds into triage. Sink-anchored on the callback functions, so a
contract that correctly inherits ``VRFConsumerBaseV2`` (whose base wrapper does
the coordinator check) or that guards the callback with a coordinator modifier /
inline ``msg.sender`` check is deliberately NOT flagged. Complementary to
``randomness_scan`` (block entropy) — no overlap.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode
from .mev_scan import _match_paren, _split_top_level

# The coordinator-called delivery callbacks (VRF v2 / v2.5 / v1).
_VRF_CALLBACK_RE = re.compile(
    r"\bfunction\s+(fulfillRandomWords|rawFulfillRandomWords|fulfillRandomness)\s*\(")
# Canonical Chainlink consumer base — inheriting it means the base's external
# wrapper already gates delivery on ``msg.sender == vrfCoordinator``.
_VRF_BASE = "VRFConsumerBase"
# Enclosing contract declaration (captures the ``is Base1, Base2`` clause).
_CONTRACT_RE = re.compile(r"\b(?:abstract\s+)?contract\s+\w+([^{;]*)\{")
_VISIBILITY_RE = re.compile(r"\b(external|public)\b")
# ``msg.sender`` counts as a coordinator gate only when it participates in a
# comparison or sits inside a ``require`` / ``if`` condition — merely logging it
# (``emit Filled(msg.sender, ...)``) or passing it as an argument is not a check.
_SENDER_CMP_RE = re.compile(r"msg\.sender\s*(?:==|!=)|(?:==|!=)\s*msg\.sender")
_REQUIRE_IF_RE = re.compile(r"\b(?:require|if)\s*\(")
# Evidence of a single-outstanding-request consumer: the id returned by
# ``requestRandomWords`` / ``requestRandomness`` is stored in a scalar state
# variable and the contract keeps no request-id-keyed mapping. Only one request
# can be in flight, so the callback need not re-bind on ``requestId``.
# The store must be into a STATE variable (`s_requestId = request…`), anchored to
# a statement boundary — a local declaration (`uint256 id = request…`, a type
# keyword before the name) is not persistent state and does not make the consumer
# single-outstanding. (re-review of #1904)
_SCALAR_REQUEST_STORE_RE = re.compile(
    r"(?:^|[;{}])\s*\w+\s*=\s*[^;=]*\brequestRandom(?:Words|ness)\s*\(",
    re.MULTILINE)
# A request-id-keyed OR request-id-valued mapping (`uint256=>…` or `…=>uint256`)
# tracks multiple outstanding requests, so the single-outstanding shortcut must
# not apply. (re-review of #1904)
_REQUEST_KEYED_MAPPING_RE = re.compile(
    r"\bmapping\s*\(\s*(?:uint\d*|bytes32)\s*=>"
    r"|\bmapping\s*\([^)]*=>\s*(?:uint\d*|bytes32)\b")


@dataclass(frozen=True)
class VrfIssue:
    """A Chainlink VRF integration-misuse exposure."""

    shape: str      # unauthenticated-vrf-callback | unchecked-vrf-request-id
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


def _match_brace(text: str, open_pos: int) -> int:
    """Index of the ``}`` matching the ``{`` at *open_pos* (or end of text)."""
    depth = 0
    for j in range(open_pos, len(text)):
        c = text[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j
    return len(text) - 1


def _enclosing_bases(text: str, pos: int) -> str:
    """Inheritance clause of the contract enclosing *pos* (``""`` if none)."""
    bases = ""
    for m in _CONTRACT_RE.finditer(text):
        if m.start() < pos:
            bases = m.group(1)
        else:
            break
    return bases


def _enclosing_contract_src(text: str, pos: int) -> str:
    """Body source of the contract enclosing *pos* (``""`` if none)."""
    decl = None
    for m in _CONTRACT_RE.finditer(text):
        if m.start() < pos:
            decl = m
        else:
            break
    if decl is None:
        return ""
    brace = decl.end() - 1  # ``_CONTRACT_RE`` matches through the opening ``{``
    return text[brace + 1:_match_brace(text, brace)]


def _sender_is_gated(body: str) -> bool:
    """True if ``msg.sender`` is used as an auth gate — in a comparison, or inside
    a ``require`` / ``if`` condition — rather than merely logged or passed along."""
    if "msg.sender" not in body:
        return False
    if _SENDER_CMP_RE.search(body):
        return True
    for m in _REQUIRE_IF_RE.finditer(body):
        lparen = body.find("(", m.end() - 1)
        rparen = _match_paren(body, lparen)
        if "msg.sender" in body[lparen + 1:rparen]:
            return True
    return False


def _tracks_single_request(contract_src: str) -> bool:
    """True if the enclosing contract is a single-outstanding-request consumer:
    it stores the VRF request id in a scalar state variable and keeps no
    request-id-keyed mapping, so ignoring the callback's ``requestId`` binds the
    fulfillment implicitly (only one request can ever be in flight)."""
    if _REQUEST_KEYED_MAPPING_RE.search(contract_src):
        return False  # tracks multiple requests by id -> must re-bind on requestId
    return bool(_SCALAR_REQUEST_STORE_RE.search(contract_src))


def _first_param_name(params: str) -> str | None:
    """Name of the first parameter (the request id), or ``None`` if unnamed.

    ``uint256 requestId`` -> ``requestId``; a bare ``uint256`` (the dev dropped
    the name) -> ``None``. The request id is a value type, so a data-location
    keyword never appears on it.
    """
    parts = _split_top_level(params)
    if not parts or not parts[0].strip():
        return None
    toks = parts[0].split()
    return toks[-1] if len(toks) >= 2 else None


def find_vrf_issues(sources: list[tuple[str, str]]) -> list[VrfIssue]:
    """Flag unauthenticated VRF callbacks and callbacks that drop the request id."""
    issues: list[VrfIssue] = []
    for path, raw in sources:
        text = strip_noncode(raw)  # blank comments/strings; offsets preserved
        for m in _VRF_CALLBACK_RE.finditer(text):
            name = m.group(1)
            lparen = text.find("(", m.end() - 1)
            rparen = _match_paren(text, lparen)
            brace = text.find("{", rparen)
            semi = text.find(";", rparen)
            if brace < 0 or (0 <= semi < brace):
                continue  # an interface / abstract declaration, no body
            params = text[lparen + 1:rparen]
            signature = text[m.start():brace]
            body = text[brace + 1:_match_brace(text, brace)]
            line = _line_of(text, m.start())

            # (1) unauthenticated callback: externally reachable, not behind the
            # base wrapper, no coordinator modifier, no inline msg.sender check.
            inherits_base = _VRF_BASE in _enclosing_bases(text, m.start())
            external = bool(_VISIBILITY_RE.search(signature))
            has_coord_mod = "oordinator" in signature  # only[VRF]Coordinator
            checks_sender = _sender_is_gated(body)
            if external and not inherits_base and not has_coord_mod and not checks_sender:
                issues.append(VrfIssue(
                    "unauthenticated-vrf-callback", path, line, f"{name}(...)",
                    f"{name} is externally callable, does not inherit "
                    "VRFConsumerBaseV2/V2Plus, and never checks msg.sender against "
                    "the VRF coordinator; anyone can call it with attacker-chosen "
                    "random words, so the randomness is fully forgeable"))

            # (2) unbound request id: the first parameter (requestId) is dropped
            # or never used, so the fulfillment is not tied to a pending request.
            # A single-outstanding-request consumer (scalar request-id store, no
            # request-keyed mapping) binds implicitly, so it is not flagged.
            pname = _first_param_name(params)
            uses_request_id = pname is not None and bool(
                re.search(rf"\b{re.escape(pname)}\b", body))
            if not uses_request_id and not _tracks_single_request(
                    _enclosing_contract_src(text, m.start())):
                issues.append(VrfIssue(
                    "unchecked-vrf-request-id", path, line, f"{name}(...)",
                    f"{name} does not use its requestId to bind the fulfillment to "
                    "a tracked pending request; a duplicate or stale coordinator "
                    "fulfillment is applied blindly (map requestId -> request and "
                    "validate it)"))
    return issues


# -- static-analysis output --------------------------------------------------

_TAG = "vrf-randomness"
_META = {
    "unauthenticated-vrf-callback": ("high", "high"),
    "unchecked-vrf-request-id": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_vrf_issues(sources):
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
        tool="vrf-scan", command="audit-core vrf-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
