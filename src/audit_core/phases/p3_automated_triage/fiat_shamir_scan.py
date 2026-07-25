"""Phase 3 - Fiat-Shamir transcript-completeness pass (taxonomy 16.7).

Row 16.7 is the weak Fiat-Shamir / "Frozen Heart" class: an on-chain verifier
for a non-interactive proof derives its challenges by hashing a *transcript*, and
the classic soundness break is that a **public input** or a **prover
commitment / round message** is omitted from that transcript. A challenge the
prover can influence (because a value it controls was not absorbed before the
challenge was squeezed) lets the prover grind or choose challenges and forge a
proof. Groth16 has **no** Fiat-Shamir transform (its challenges live in the
trusted setup), so it is out of scope; PLONK / Halo2 / Nova / Bulletproofs all
use a Fiat-Shamir transcript and are in scope.

This is the semi-automatable half of 16.7, in the same file-scoped style as
``precompile-crypto-scan``; it maps to the ``zk-proof-forgery`` bug class and
complements the 5.12 ZK circuit-analysis lane and the ``4.19`` expert review.

Behaviour (fires only on a Fiat-Shamir verifier surface; a complete transcript —
every public input and every commitment absorbed before its challenge — stays
quiet):

- **Proving-system detection.** Fire only when a Fiat-Shamir proving system
  (PLONK / Halo2 / Nova / Bulletproofs) *and* a challenge / transcript concept
  are present. A Groth16-only verifier has neither and produces **no** finding.
- **Reconstructable transcript** — a challenge-derivation function with a
  concrete ``keccak`` / Poseidon transcript hash is present. Enumerate the values
  the transcript *should* absorb (all public inputs + every prover commitment /
  round message declared on the proof) and check each is referenced in the
  challenge-derivation region. A public input or round message not absorbed
  before challenge generation is flagged ``fiat-shamir-incomplete-transcript``.
- **Unreconstructable transcript** — the Fiat-Shamir surface is present but the
  transcript can't be statically reconstructed (challenges squeezed by an opaque
  external transcript object / library, or derived inside a nested assembly
  (Yul) function, which sees only its own parameters and reaches calldata /
  memory through raw pointers). Emit a ``fiat-shamir-review-checklist`` finding
  (absorbed-vs-expected list) at lower confidence for expert review — never a
  silent pass.

Source-level heuristic pass, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.logic import Datalog

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# A declared transcript input (public inputs, each commitment) that the deriver
# body never absorbs is unabsorbed — a declared-vs-absorbed negation join. (#2004)
_RULES = """
unabsorbed(X) :- declared(X), not absorbed(X).
"""

# -- Proving-system surface --------------------------------------------------
# Fiat-Shamir systems (PLONK / Halo2 / Nova / Bulletproofs). Groth16 is
# deliberately absent: it has no Fiat-Shamir transform.
# Substring markers (not \b-bounded) so identifiers such as ``PlonkVerifier`` /
# ``Halo2Verifier`` still match; ``nova`` keeps a boundary (common substring).
_FS_SYSTEM_RE = re.compile(
    r"plonk|halo\s?2|bulletproof|inner[_\s]?product|relaxedr1cs|folding"
    r"|\bnova\b",
    re.IGNORECASE)
# A challenge / transcript concept anywhere in the verifier.
_CHALLENGE_RE = re.compile(
    r"challenge|transcript|squeeze|fiat[-_\s]?shamir", re.IGNORECASE)
# A concrete transcript hash — the thing that makes a transcript statically
# reconstructable. A challenge squeezed by an external ``transcript`` object
# with no visible hash is *not* reconstructable.
_TRANSCRIPT_HASH_RE = re.compile(
    r"keccak256|keccak\b|Poseidon|poseidon|blake2|sha256|mimc|MiMC",
    re.IGNORECASE)
# Names a derived challenge tends to take (PLONK beta/gamma/alpha/zeta/nu/u,
# Halo2 theta/beta/gamma/y/x). Used to recognise a challenge-derivation body.
_CHALLENGE_VAR_RE = re.compile(
    r"\b(?:beta|gamma|alpha|zeta|theta|xi|nu|challenge\w*)\b", re.IGNORECASE)

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")

# A commitment / round-message field on a proof struct: a curve point.
_COMMITMENT_FIELD_RE = re.compile(
    r"(?:uint256\[2\]|uint256\[2\]\s+memory|G1Point|G2Point|G1Affine|G2Affine)"
    r"\s+(\w+)\s*;")
_STRUCT_RE = re.compile(r"\bstruct\s+(\w+)\s*\{")
# The dominant snarkjs-generated PLONK / Halo2 verifier has NO proof struct: it
# passes every commitment as one flat ``uint256[N] calldata _proof`` array (N a
# multiple of the coordinates-per-point, i.e. > 2). Treat that whole array as a
# single commitment surface so the transcript-absorption check has something to
# bind against instead of silently seeing ``commitments == []``.
_FLAT_PROOF_RE = re.compile(
    r"\buint256\s*\[\s*(\d+)\s*\]\s+(?:calldata|memory)\s+(\w+)")
# A proof decoded into individual affine coordinates: a ``uint256 Ax, uint256 Ay``
# (or ``A_x`` / ``A_y``) pair is one G1 commitment. Captured as base / separator /
# axis so an x- and a y-coordinate sharing a base can be paired.
_COORD_RE = re.compile(r"\buint256\s+(\w*?)(_?)([xXyY])\b")

# The public-input surface (the token this verifier uses for its public inputs).
_PUBINPUT_RE = re.compile(
    r"\b(_pubSignals|pubSignals|publicSignals|publicInputs|publicInput"
    r"|publicSignal|instances)\b")


@dataclass(frozen=True)
class FiatShamirIssue:
    """A Fiat-Shamir transcript-completeness exposure."""

    shape: str  # fiat-shamir-incomplete-transcript | fiat-shamir-review-checklist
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


def _snippet(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    if end == -1:
        end = len(text)
    return text[start:end].strip()[:120]


def _match_brace(text: str, open_pos: int) -> int:
    """Index of the ``}`` matching the ``{`` at *open_pos* (or ``len(text)``)."""
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text)


@dataclass(frozen=True)
class _Func:
    name: str
    line: int
    body: str  # inner body, brace-exclusive (the signature is NOT included)
    start: int = 0  # offset of the first byte of ``body`` in the source
    end: int = 0    # offset just past the last byte of ``body``


def _functions(text: str) -> list[_Func]:
    """Every function with its inner body (signature excluded), so that a
    parameter name only counts as *used* when it appears in a statement."""
    out: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # interface / abstract declaration, no body
        end = _match_brace(text, brace)
        out.append(_Func(
            m.group(1), _line_of(text, m.start()), text[brace + 1:end],
            brace + 1, end))
    return out


def _is_nested(funcs: list[_Func], func: _Func) -> bool:
    """True when *func* is declared inside another function's body.

    Solidity forbids nested function definitions, so a ``function`` inside
    another function body is necessarily a **Yul** function in an ``assembly``
    block. That matters for transcript reconstruction: a Yul function can only
    see its own parameters (the language gives it no access to enclosing
    Solidity variables) and it reads calldata / memory through raw pointers, so
    the calldata identifiers a transcript absorbs — ``_proof`` /
    ``_pubSignals`` — are *structurally guaranteed* never to appear in its
    body. Testing absorption by identifier there is unsound in both directions.
    (#2560)
    """
    return any(
        f is not func and f.start <= func.start and func.end <= f.end
        for f in funcs)


def _commitment_names(text: str) -> list[str]:
    """The prover commitment / round-message names whose absorption into the
    transcript must be checked, in declaration order, de-duplicated. Three
    shapes are recognised:

    * curve-point fields on a proof struct (``uint256[2] A`` / ``G1Point A``);
    * the dominant snarkjs flat proof array (``uint256[24] calldata _proof``,
      no struct at all) — the whole array as one commitment surface; and
    * a proof decoded into individual ``uint256 Ax, Ay`` affine-coordinate
      scalars — one commitment per x/y pair, represented by its x-coordinate.
    """
    names: list[str] = []

    def _add(name: str) -> None:
        if name and name not in names:
            names.append(name)

    # (a) curve-point fields declared on a proof struct.
    for sm in _STRUCT_RE.finditer(text):
        brace = text.find("{", sm.end() - 1)
        if brace == -1:
            continue
        end = _match_brace(text, brace)
        body = text[brace + 1:end]
        for fm in _COMMITMENT_FIELD_RE.finditer(body):
            _add(fm.group(1))

    # (b) flat snarkjs proof array ``uint256[N] calldata _proof`` (N > 2, a
    #     multi-point proof with a proof-like name) — one commitment surface.
    for fm in _FLAT_PROOF_RE.finditer(text):
        if int(fm.group(1)) > 2 and "proof" in fm.group(2).lower():
            _add(fm.group(2))

    # (c) a proof decoded into ``uint256 Ax, Ay`` affine coordinates: one G1
    #     commitment per base declaring BOTH an x- and a y-coordinate, keyed by
    #     the x-coordinate scalar (a concrete token the transcript would absorb).
    coords: dict[str, dict[str, str]] = {}
    for cm in _COORD_RE.finditer(text):
        base, sep, axis = cm.group(1), cm.group(2), cm.group(3)
        if not base:
            continue
        coords.setdefault(base, {})[axis.lower()] = base + sep + axis
    for base, axes in coords.items():
        # Only a base that *signals* a prover commitment counts: a conventional
        # commitment label (uppercase-led, e.g. A / B / C / Z / T1 / W) or a
        # commitment-signaling word. This mirrors branch (b)'s ``"proof" in
        # name`` guard and excludes EC-scratch helper coordinates (``px`` /
        # ``ax``) and generator / VK points (``gX``) — lowercase, non-signalling
        # bases the transcript would never absorb — so they don't fabricate a
        # false incomplete-transcript finding.
        if "x" in axes and "y" in axes and (
            base.lstrip("_")[:1].isupper()
            or re.search(r"proof|comm|commit|round|wire|witness|poly", base, re.I)
        ):
            _add(axes["x"])

    return names


def _challenge_deriver(funcs: list[_Func]) -> _Func | None:
    """The challenge-derivation function: one whose name speaks of a challenge /
    transcript, or whose body squeezes a challenge variable from a concrete
    transcript hash. Returns ``None`` when no reconstructable deriver exists."""
    marked = [(f, _is_nested(funcs, f)) for f in funcs]

    def _pick(pred) -> _Func | None:
        # Within a criterion, a top-level (Solidity) deriver wins over a nested
        # Yul one: its transcript is reconstructable by identifier, a Yul one's
        # is not, so preferring it keeps a real check instead of degrading the
        # file to a checklist. The criteria order itself is unchanged. (#2560)
        for want_nested in (False, True):
            for f, nested in marked:
                if nested is want_nested and pred(f):
                    return f
        return None

    return _pick(
        lambda f: _CHALLENGE_RE.search(f.name) is not None
        and _TRANSCRIPT_HASH_RE.search(f.body) is not None
    ) or _pick(
        lambda f: _TRANSCRIPT_HASH_RE.search(f.body) is not None
        and _CHALLENGE_VAR_RE.search(f.body) is not None
    )


def _checklist_issue(
    path: str, line: int, snippet: str, cause: str, expected_str: str,
) -> FiatShamirIssue:
    """A ``fiat-shamir-review-checklist`` finding: the Fiat-Shamir surface is
    present but the transcript cannot be statically reconstructed — *cause* says
    why. Lower-confidence expert review, never a silent pass and never a hard
    (HIGH) incomplete-transcript claim the evidence can't carry. (#2560)"""
    return FiatShamirIssue(
        "fiat-shamir-review-checklist", path, line, snippet,
        "a Fiat-Shamir verifier (PLONK / Halo2 / Nova / Bulletproofs) derives "
        f"challenges from a transcript that cannot be statically reconstructed "
        f"({cause}). This is a weak-Fiat-Shamir (\"Frozen Heart\") review "
        "checklist, not a pass: confirm by hand that the transcript absorbs "
        f"every EXPECTED value [{expected_str}] — all public inputs and every "
        "prover commitment / round message — BEFORE the corresponding challenge "
        "is drawn. A value the prover controls that is absorbed after (or never) "
        "lets it grind the challenge and forge a proof (4.19 / 5.12 lane)")


def find_fiat_shamir_issues(
    sources: list[tuple[str, str]],
) -> list[FiatShamirIssue]:
    """Flag Fiat-Shamir transcript-completeness hazards on verifier surfaces."""
    issues: list[FiatShamirIssue] = []
    for path, raw in sources:
        # Blank comments + string literals (offsets preserved) before any
        # matching, so a proving-system / challenge token that appears only in a
        # NatSpec header (e.g. a Groth16 file whose comment mentions "PLONK-style
        # Fiat-Shamir challenge") cannot fabricate a finding. Siblings
        # (precompile-crypto / vrf) strip the same way.
        text = strip_noncode(raw)
        # -- proving-system gate: a Fiat-Shamir system + a challenge concept.
        #    A Groth16-only verifier has neither → no finding. ---------------
        if not (_FS_SYSTEM_RE.search(text) and _CHALLENGE_RE.search(text)):
            continue

        funcs = _functions(text)
        deriver = _challenge_deriver(funcs)
        commitments = _commitment_names(text)
        pub = _PUBINPUT_RE.search(text)
        pub_token = pub.group(1) if pub else None

        expected: list[str] = []
        if pub_token:
            expected.append(f"public inputs ({pub_token})")
        expected.extend(commitments)
        expected_str = ", ".join(expected) or "all public inputs + commitments"

        if deriver is None:
            # Fiat-Shamir surface present but the transcript can't be statically
            # reconstructed (challenges squeezed by an opaque external transcript
            # / library). Emit a checklist for expert review — never a silent
            # pass.
            ch = _CHALLENGE_RE.search(text)
            issues.append(_checklist_issue(
                path, _line_of(text, ch.start() if ch else 0),
                _snippet(text, ch.start() if ch else 0),
                "the challenge is squeezed by an opaque external transcript "
                "object / library, with no concrete keccak / Poseidon absorb "
                "visible here",
                expected_str))
            continue

        if _is_nested(funcs, deriver):
            # The deriver is a nested assembly (Yul) function — the canonical
            # snarkjs-generated PLONK verifier shape, whose
            # ``calculateChallenges(pMem, pPublic)`` receives the transcript
            # through Yul parameters and reads calldata through raw pointers.
            # The declared calldata identifiers (``_proof`` / ``_pubSignals``)
            # can never appear in such a body, so the identifier-absorption join
            # below would report a *complete* transcript as two HIGH
            # incomplete-transcript findings. The absorbed set is not
            # recoverable here in either direction, so withhold the hard signal
            # and degrade to the expert-review checklist. (#2560)
            issues.append(_checklist_issue(
                path, deriver.line, f"function {deriver.name}",
                "the challenges are derived inside the nested assembly (Yul) "
                f"function `{deriver.name}`, which by language rule sees only "
                "its own parameters and reaches calldata / memory through raw "
                "pointers, so the absorbed set cannot be recovered by "
                "identifier",
                expected_str))
            continue

        # -- reconstructable: enumerate expected absorbs vs the deriver body.
        # A declared input the deriver never absorbs is unabsorbed (the rule).
        region = deriver.body
        engine = Datalog().add_rules(_RULES)
        if pub_token:
            engine.add_fact("declared", (pub_token,))
            if re.search(rf"\b{re.escape(pub_token)}\b", region):
                engine.add_fact("absorbed", (pub_token,))
        for c in commitments:
            engine.add_fact("declared", (c,))
            if re.search(rf"\b{re.escape(c)}\b", region):
                engine.add_fact("absorbed", (c,))
        model = engine.run()

        if pub_token and model.contains("unabsorbed", (pub_token,)):
            issues.append(FiatShamirIssue(
                "fiat-shamir-incomplete-transcript", path, deriver.line,
                f"function {deriver.name}",
                f"the Fiat-Shamir transcript in {deriver.name} does not absorb "
                f"the public inputs ({pub_token}) before squeezing its "
                "challenge; a public input omitted from the challenge hash lets "
                "the prover choose it after the fact (weak Fiat-Shamir / \"Frozen "
                "Heart\"), forging a proof for arbitrary public inputs. Absorb "
                "every public input into the transcript before the first "
                "challenge is drawn"))

        for c in commitments:
            if not model.contains("unabsorbed", (c,)):
                continue
            issues.append(FiatShamirIssue(
                "fiat-shamir-incomplete-transcript", path, deriver.line,
                f"function {deriver.name}",
                f"the Fiat-Shamir transcript in {deriver.name} does not absorb "
                f"the prover commitment / round message `{c}` before the "
                "challenge that should depend on it; a round message omitted from "
                "the transcript lets the prover grind or choose that challenge "
                "(weak Fiat-Shamir / \"Frozen Heart\"), breaking soundness. "
                "Absorb every commitment into the transcript before the "
                "challenge it must bind"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "fiat-shamir"
_META = {
    "fiat-shamir-incomplete-transcript": ("high", "medium"),
    "fiat-shamir-review-checklist": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_fiat_shamir_issues(sources):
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
        tool="fiat-shamir-scan", command="audit-core fiat-shamir-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
