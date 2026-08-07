"""Phase 3.1.48 — Process / Specification defects → ``process-defect`` findings.

Taxonomy **class 36 (Process / Specification Defects)** — the certification-relevant
(EEA EthTrust v3 [Q]/[M]) documentation-layer defects that have no SCWE / OWASP
code-bug equivalent. The pipeline already *observes* every one of these:

* the **Phase 0** intake documentation-readiness gate records whether a spec /
  architecture / threat-model artifact exists,
* **Phase 2.3** spec reconstruction and the **4.15** spec-conformance lane surface
  implementation-vs-documentation drift,
* the source-level construct scans surface dangerous constructs.

They were never *emitted* as first-class findings, so a missing spec / threat model
stayed implicit in a phase gate. This module is the thin wiring that turns those
observations into explicit ``process-defect`` findings (canonical bug-class ID
reserved in ``docs/bug classes/bug-class-taxonomy.md``). Everything here is
deliberately **certification / informational** severity — "no threat-model
documentation provided" — so it never pollutes critical/high triage.

Rows: 36.1 no business-logic spec, 36.2 no architecture doc, 36.3 no threat model
(Phase 0 intake gate); 36.4 implementation-diverges-from-docs (4.15 lane); 36.5
undocumented dangerous-construct use (construct scans); 36.6 missing NatSpec on
public interfaces (this module).
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import (
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Canonical taxonomy bug-class ID (reserved in bug-class-taxonomy.md).
BUG_CLASS = "process-defect"

# Provenance for the engagement-level rows, which have no source line. Pointing a
# finding at the artefact that evidences it keeps every row schema-valid (non-empty
# ``file``, ``line >= 1``) and answers "where did this claim come from?". (#3290)
#: Relative to the RUN's output directory, not to the repo. The literals used
#: to be hardcoded with an `audit-output/` prefix, written when the output dir
#: was assumed to be in-repo; #3509 made the default a SIBLING of the target so
#: no producer walking the target can reach the artefacts. So every 36.1/36.2/
#: 36.3 row pointed at a path that does not exist, and `cross_referencing`
#: carried it into `extraReviewTargets` — one of only two entries on that run,
#: and un-openable. `validate` cannot catch it because the row is schema-valid,
#: which is exactly what the literal was introduced to guarantee. A `file` that
#: answers "where did this claim come from?" with a WRONG answer is worse than
#: one that answers with an empty one. (#3586, #3509, #3290)
_INTAKE_REL = "p0_scoping/intake.json"
_BLR_REL = "p4_manual_review/business-logic-review.json"

#: Kept for the callers that supply no output dir: the pre-#3509 in-repo layout
#: is still what an `audit-output/` inside the repo looks like.
_INTAKE_PROVENANCE = f"audit-output/{_INTAKE_REL}"
_BLR_PROVENANCE = f"audit-output/{_BLR_REL}"


def provenance_path(rel: str, output_dir: Path | None) -> str:
    """The artefact path a row points at, against the run's real output dir."""
    if output_dir is None:
        return f"audit-output/{rel}"
    return str(Path(output_dir) / rel)


def _finding(
    row: str,
    detail: str,
    *,
    severity: str = "informational",
    file: str = "",
    line: int = 0,
) -> StaticAnalysisFinding:
    """Build a ``process-defect`` finding for taxonomy *row* (e.g. ``36.1``).

    The ``detector`` carries the canonical bug-class ID plus the row it evidences
    (``process-defect-36.1``); the ``[process-defect]`` description tag mirrors the
    other source-level scans so downstream triage groups the class.

    Rows 36.1–36.4 are *engagement-level* facts ("no spec was provided") with no
    source line, and they used to ship ``file=""``/``line=0``. That failed the
    artefact schema — ``audit-core validate`` reported 22 errors and 199 warnings,
    all of them these rows — and told an auditor nothing about where the claim came
    from. They now point at the **artefact that evidences them** (the p0 intake
    gate, the 4.15 business-logic review), which both satisfies the schema and is
    the location a reader actually wants. (#3290)
    """
    return StaticAnalysisFinding(
        detector=f"{BUG_CLASS}-{row}",
        severity=severity,
        file=file,
        line=line,
        description=f"[{BUG_CLASS}] {detail}",
        confidence="high",
    )


# ── 36.1 / 36.2 / 36.3 — Phase 0 intake documentation-readiness gate ────────

# Map the intake gate's readiness-item names to the class-36 row they evidence
# and the certification-style message emitted when the item is absent.
_READINESS_ROWS: dict[str, tuple[str, str]] = {
    "spec/whitepaper": (
        "36.1",
        "no business-logic specification provided: invariants can only be "
        "validated against the code's own (possibly wrong) logic, not intended "
        "behaviour",
    ),
    "architecture diagram": (
        "36.2",
        "no system-architecture documentation provided: roles, trust "
        "assumptions and component interactions are undocumented",
    ),
    "threat model": (
        "36.3",
        "no threat-model documentation provided: there is no documented "
        "adversary model to audit the design against",
    ),
}


def readiness_findings(
    readiness: object, output_dir: Path | None = None,
) -> list[StaticAnalysisFinding]:
    """Surface the Phase 0 intake gate's missing-artifact flags → 36.1–36.3.

    Accepts a ``DocumentationReadiness`` dataclass or its ``to_dict()`` form; any
    readiness item that did not pass and maps to a class-36 row is emitted.
    """
    items = _readiness_items(readiness)
    out: list[StaticAnalysisFinding] = []
    for item in items:
        name = str(item.get("item", "")).strip()
        row = _READINESS_ROWS.get(name)
        if row is None or item.get("passed"):
            continue
        out.append(_finding(
            row[0], row[1],
            file=provenance_path(_INTAKE_REL, output_dir), line=1,
        ))
    return out


def _readiness_items(readiness: object) -> list[dict]:
    if readiness is None:
        return []
    if isinstance(readiness, dict):
        raw = readiness.get("items") or []
    else:
        raw = getattr(readiness, "items", []) or []
    items: list[dict] = []
    for it in raw:
        if isinstance(it, dict):
            items.append(it)
        else:
            items.append({
                "item": getattr(it, "item", ""),
                "passed": getattr(it, "passed", False),
            })
    return items


# ── 36.4 — implementation diverges from documentation (4.15 lane) ───────────

def conformance_findings(
    business_logic_review: dict | None,
    output_dir: Path | None = None,
) -> list[StaticAnalysisFinding]:
    """Map the 4.15 spec-conformance lane's drift items → 36.4.

    Each ``spec-drift`` conformance item (``status == "drift"``) is a documented
    claim the code appears to contradict — an implementation-diverges-from-docs
    defect, emitted low-severity for the reviewer to resolve.
    """
    out: list[StaticAnalysisFinding] = []
    for item in (business_logic_review or {}).get("items", []) or []:
        if not isinstance(item, dict):
            continue
        if item.get("category") != "spec-drift" or item.get("status") != "drift":
            continue
        spec = str(item.get("spec", "")).strip()
        detail = (
            f'documentation claims "{spec}" but the code appears to diverge. '
            "Resolve the spec-vs-code gap"
            if spec else
            "documentation and implementation diverge. Resolve the spec-vs-code gap"
        )
        out.append(_finding(
            "36.4", detail, severity="low",
            file=provenance_path(_BLR_REL, output_dir), line=1,
        ))
    return out


# ── source parsing (36.5 / 36.6) ────────────────────────────────────────────

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(")
_EVENT_RE = re.compile(r"\bevent\s+(\w+)\s*\(")
_VISIBILITY_RE = re.compile(r"\b(public|external)\b")

# NatSpec markers — a ``///`` line or a ``/** … */`` doc block / tag.
_NATSPEC_TAG_RE = re.compile(r"@notice|@dev|@param|@return|@inheritdoc|@custom")

# A source line that is (the continuation of) a comment. Used both to walk up a
# ``/* … */`` doc block above a declaration and to walk the run of comment lines
# directly above a dangerous construct when checking for an adjacent note.
_COMMENT_LINE_RE = re.compile(r"^\s*(?://|/\*|\*)")


def _header(text: str, start: int) -> str:
    """The declaration header — from *start* up to the first ``{`` or ``;``."""
    brace = text.find("{", start)
    semi = text.find(";", start)
    ends = [e for e in (brace, semi) if e != -1]
    end = min(ends) if ends else len(text)
    return text[start:end]


def _natspec_block_above(text: str, decl_start: int) -> str:
    """The ``///`` / ``/** … */`` NatSpec block directly above *decl_start*, or ``""``.

    Only a NatSpec comment counts: a run of ``///`` lines, or a ``/** … */`` doc
    block (a plain ``/* … */`` block only when it carries a NatSpec tag). Any
    non-comment or blank line breaks the block — both directly above the
    declaration and anywhere inside the upward walk of a ``/* … */`` block.
    """
    # Strip only the declaration line's own leading indentation (spaces / tabs),
    # never the trailing newline(s): a plain ``.rstrip()`` would swallow an
    # intervening blank line, making the "blank line breaks the block" guard
    # below unreachable (a NatSpec detached by a blank line would count as
    # present).
    lines = text[:decl_start].rstrip(" \t").splitlines()
    j = len(lines) - 1
    if j < 0 or lines[j].strip() == "":
        return ""
    s = lines[j].strip()
    if s.startswith("///"):
        block: list[str] = []
        while j >= 0 and lines[j].strip().startswith("///"):
            block.append(lines[j].strip())
            j -= 1
        return " ".join(reversed(block))
    if s.endswith("*/"):
        block = [s]
        # A one-line ``/* … */`` closes the block it opens; only a ``*/`` that
        # closes a block opened on an earlier line needs the upward walk.
        opened = s.startswith("/*")
        k = j - 1
        while not opened and k >= 0:
            bs = lines[k].strip()
            # Mirror the ``///`` branch: a blank line or a line that is not a
            # comment continuation breaks the block (#2597). Without this guard
            # the walk ran all the way up to the previous ``/*`` opener,
            # absorbing arbitrary intervening source — so an unrelated earlier
            # doc block counted as *this* declaration's NatSpec and silently
            # suppressed both 36.6 and 36.5.
            if not bs or not _COMMENT_LINE_RE.match(lines[k]):
                return ""
            block.append(bs)
            if bs.startswith("/*"):
                opened = True
            k -= 1
        if not opened:
            return ""  # ran off the top of the file without an opener
        joined = " ".join(reversed(block))
        if "/**" in joined or _NATSPEC_TAG_RE.search(joined):
            return joined
    return ""


def _has_natspec_above(text: str, decl_start: int) -> bool:
    """True when a NatSpec block sits directly above *decl_start* (36.6)."""
    return bool(_natspec_block_above(text, decl_start))


# ── 36.6 — missing NatSpec on public interfaces ─────────────────────────────

def natspec_findings(
    sources: list[tuple[str, str]],
) -> list[StaticAnalysisFinding]:
    """Flag public / external functions and events carrying no NatSpec → 36.6."""
    out: list[StaticAnalysisFinding] = []
    for path, raw in sources:
        # Match over comment/string-stripped source so a ``function``/``event``
        # keyword *inside* a comment or string (e.g. a NatSpec ``@dev unlike
        # function reset()…``) is not mistaken for a real declaration. Offsets
        # are preserved, so ``raw`` is still the reference for the NatSpec block
        # directly above the declaration.
        text = strip_noncode(raw, strings=True)
        for m in _FUNC_RE.finditer(text):
            header = _header(text, m.start())
            if not _VISIBILITY_RE.search(header):
                continue
            if _has_natspec_above(raw, m.start()):
                continue
            out.append(_finding(
                "36.6",
                f"public/external function `{m.group(1)}` has no NatSpec. Intent "
                "cannot be compared to behaviour; annotate with @notice/@dev",
                file=path, line=_line_of(text, m.start()),
            ))
        for m in _EVENT_RE.finditer(text):
            if _has_natspec_above(raw, m.start()):
                continue
            out.append(_finding(
                "36.6",
                f"event `{m.group(1)}` has no NatSpec. Annotate with @notice/@dev",
                file=path, line=_line_of(text, m.start()),
            ))
    return out


# ── 36.5 — undocumented dangerous-construct use ─────────────────────────────

# Dangerous constructs whose use warrants explicit documentation (EthTrust [M]
# "Document Special Code Use"): assembly, delegatecall, block-data randomness,
# and oracle price reads.
_DANGEROUS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("inline assembly", re.compile(r"\bassembly\s*\{")),
    ("delegatecall", re.compile(r"\.\s*delegatecall\s*\(")),
    ("block-data randomness",
     re.compile(r"\bblockhash\s*\(|\bblock\.prevrandao\b|\bblock\.difficulty\b")),
    ("oracle price read",
     re.compile(r"\blatestRoundData\b|\blatestAnswer\b")),
)


def _function_spans(text: str) -> list[tuple[int, str, int, str]]:
    """Return ``(decl_start, name, body_start, body)`` for every function body.

    *text* must be comment/string-stripped (see ``construct_findings``) so a
    ``}`` inside a string literal cannot prematurely close the brace match and
    truncate the body. ``body_start`` is the offset of the opening ``{`` so the
    caller can map a match inside *body* back to an absolute source position.
    """
    spans: list[tuple[int, str, int, str]] = []
    for m in _FUNC_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # declaration only (interface / abstract) — no body
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        spans.append((m.start(), m.group(1), brace, text[brace:j + 1]))
    return spans


# The special-code-use documentation a dangerous construct warrants is an
# implementation note (@dev / @custom), not merely a user-facing @notice.
_SPECIAL_USE_RE = re.compile(r"@dev|@custom")


def _note_adjacent(raw: str, pos: int) -> bool:
    """True when a @dev/@custom note is *construct-adjacent* to offset *pos*.

    Adjacent means on the construct's own line (a trailing ``// @dev …``) or in
    the contiguous run of comment lines immediately above it. A note elsewhere in
    the body does not count — that is what let an unrelated inline annotation
    document the whole function.
    """
    lines = raw.splitlines()
    idx = raw.count("\n", 0, pos)  # 0-based line index of the construct
    if idx >= len(lines):
        return False
    if _SPECIAL_USE_RE.search(lines[idx]):
        return True
    k = idx - 1
    while k >= 0 and _COMMENT_LINE_RE.match(lines[k]):
        if _SPECIAL_USE_RE.search(lines[k]):
            return True
        k -= 1
    return False


def _construct_documented(raw: str, decl_start: int, construct_pos: int) -> bool:
    """A construct is documented only if a @dev/@custom note explains its special
    use *construct-adjacently*: in the NatSpec block directly above the function,
    or in a comment on the construct's own line / the lines immediately above it.

    A note anywhere else in the body no longer suppresses the finding, so an
    unrelated inline annotation cannot mark an unrelated construct as documented.
    """
    if _SPECIAL_USE_RE.search(_natspec_block_above(raw, decl_start)):
        return True
    return _note_adjacent(raw, construct_pos)


def construct_findings(
    sources: list[tuple[str, str]],
) -> list[StaticAnalysisFinding]:
    """Flag dangerous constructs used without the documentation they warrant → 36.5."""
    out: list[StaticAnalysisFinding] = []
    for path, raw in sources:
        # Detect over comment/string-stripped source so a dangerous token inside
        # a comment/string (``// we avoid .delegatecall()``) is not a false hit
        # and a ``}`` in a string cannot truncate the body; keep ``raw`` for the
        # documentation check, whose evidence lives in comments.
        text = strip_noncode(raw, strings=True)
        for decl_start, name, body_start, body in _function_spans(text):
            hit, hit_pos = None, -1
            for label, rx in _DANGEROUS:
                m = rx.search(body)
                if m is not None:
                    hit, hit_pos = label, body_start + m.start()
                    break
            if hit is None:
                continue
            if _construct_documented(raw, decl_start, hit_pos):
                continue
            out.append(_finding(
                "36.5",
                f"function `{name}` uses {hit} with no NatSpec documenting the "
                "special code use. Document why the construct is used and its "
                "safety argument",
                severity="low",
                file=path, line=_line_of(text, decl_start),
            ))
    return out


# ── aggregation / static-analysis output ────────────────────────────────────

def scan_findings(
    sources: list[tuple[str, str]],
) -> list[StaticAnalysisFinding]:
    """Source-derivable process-defect findings (36.5 + 36.6)."""
    return natspec_findings(sources) + construct_findings(sources)


def scan_repo(
    repo: Path,
    *,
    readiness: object = None,
    business_logic_review: dict | None = None,
    output_dir: Path | None = None,
) -> list[StaticAnalysisFinding]:
    """All available process-defect findings for *repo*.

    36.5 / 36.6 come from the repo sources; 36.1–36.3 from the Phase 0
    ``readiness`` gate and 36.4 from the 4.15 ``business_logic_review`` when those
    artifacts are supplied.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    findings = scan_findings(gather_sources(Path(repo)))
    findings = readiness_findings(readiness, output_dir) + findings
    findings += conformance_findings(business_logic_review, output_dir)
    return findings


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    from dataclasses import asdict
    runs.append(asdict(StaticAnalysisRun(
        tool="process-defect-scan", command="audit-core process-defect-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
