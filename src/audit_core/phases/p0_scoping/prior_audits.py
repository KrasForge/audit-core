"""Prior audit reports a target *links to* rather than vendors. (#3493)

``detect_previous_audits`` only ever looked at files already in the repository,
and ``detect_known_issues`` only at local ``*known*.md`` / ``.txt``. A target
that links its prior report -- the overwhelmingly common case -- therefore
produced ``previousAudits: []`` and ``knownIssues: null``, silently.

The obvious loss is known-issue suppression. The larger one is **incomplete-fix
detection**, which is the highest-value thing prior-audit data provides and is
not inferable from the code alone: a fix applied to two of three adapters, a fee
cap added as recommended but itself left unbounded, a second recommendation
never implemented at all. Each of those converts an ordinary finding into a
regression against a paid, published, fixed issue -- or a trusted-admin finding
a judge would wave away into an unimplemented-recommendation finding they cannot.

**On fetching.** Discovery is offline and always on: recording that a report
exists, and where, is most of the value and carries no risk. Retrieval is
**opt-in**, because the URL is read out of a file in the audit *target* -- an
untrusted, attacker-influenceable source -- and following it makes an outbound
request on that content's say-so. When retrieval is off or fails, the URL is
still recorded together with a coverage limitation naming it, so the operator
can fetch it by hand. What must never happen is ``previousAudits: []`` when the
README named one.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

from audit_core.models import KnownIssueEntry, PreviousAuditEntry

if TYPE_CHECKING:
    from audit_core.jev import JevSession

__all__ = [
    "detect_linked_audits", "extract_report_text", "parse_report_findings",
    "fetch_enabled", "fetch_linked_issues", "FETCH_ENV_VAR",
    "classify_report_rows", "linked_audit_candidates",
]

#: Opt in to retrieving a linked report. Off by default -- see the module
#: docstring: the URL comes from the audit target.
FETCH_ENV_VAR = "AUDIT_CORE_FETCH_PRIOR_AUDITS"

#: Markdown inline link: `[text](href)`.
_MD_LINK = re.compile(r"\[([^\]]{0,200})\]\(\s*(<?)([^)\s>]+)\2[^)]*\)")

#: A heading that introduces a prior-audit section. The link under it need not
#: say "audit" itself -- "The full report is available [here](...)" is the
#: normal phrasing, and keying only on link text misses it.
_AUDIT_HEADING = re.compile(
    r"^#{1,6}\s*.*\b(audit|audits|security\s+review|security\s+assessment|"
    r"assessments|reviews)\b.*$",
    re.IGNORECASE | re.MULTILINE,
)

#: Link text or href that identifies an audit report on its own.
_AUDIT_LINK = re.compile(
    r"audit|security.review|security.assessment|pentest", re.IGNORECASE,
)

#: Docs worth scanning for the link. The README is where it almost always is.
_DOC_GLOBS = ("README*", "readme*", "docs/**/*.md", "SECURITY*", "security*")

#: How far past an audit heading a link still counts as being "under" it.
#: Generous enough for a sentence or two of preamble, short enough that the
#: next section's links do not get swept in.
_HEADING_WINDOW = 600


def fetch_enabled(explicit: bool | None = None) -> bool:
    """Whether retrieving a linked report is permitted this run. (#3493)"""
    if explicit is not None:
        return explicit
    return os.environ.get(FETCH_ENV_VAR, "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def _auditor_of(text: str, href: str) -> str:
    from audit_core.phases.p0_scoping.scope_recon import _AUDITOR_HINTS

    # The hint keys are filename-shaped (`trail-of-bits`, `trailofbits`), and
    # link text is prose (`Trail of Bits audit`). Normalise every separator to
    # a hyphen and also try the un-separated form, so both spellings hit.
    raw = f"{text} {href}".lower()
    hyphenated = re.sub(r"[\s_%20]+", "-", raw)
    collapsed = re.sub(r"[^a-z0-9]+", "", raw)
    for hint, name in _AUDITOR_HINTS.items():
        if hint in hyphenated or hint.replace("-", "") in collapsed:
            return name
    return ""


def _heading_spans(text: str) -> list[tuple[int, int]]:
    """``(start, end)`` windows following each prior-audit heading."""
    return [
        (m.end(), min(m.end() + _HEADING_WINDOW, len(text)))
        for m in _AUDIT_HEADING.finditer(text)
    ]


def linked_audit_candidates(repo: Path) -> list[dict]:
    """Every README/docs link that could be a prior-audit report. (#3736)

    Each item is ``{"entry", "label", "href", "window", "heuristic"}``, in
    document order and one per link occurrence. ``heuristic`` is the
    heading-and-href rule :func:`detect_linked_audits` applies; ``window`` is
    the text that rule reads (the heading and the 600 characters under it, or
    the link's own surroundings), which is the state a typed answer is asked
    over. Pure over the repo's files.
    """
    out: list[dict] = []
    for path in _doc_files(repo):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        spans = _heading_spans(text)
        for m in _MD_LINK.finditer(text):
            label, href = m.group(1).strip(), m.group(3).strip()
            if not href.lower().startswith(("http://", "https://")):
                continue
            span = next(((s, e) for s, e in spans if s <= m.start() < e), None)
            under_heading = span is not None
            named = bool(_AUDIT_LINK.search(label) or _AUDIT_LINK.search(href))
            if not (under_heading or named):
                continue
            # A link under an audit heading that is plainly something else --
            # a badge, a CI status, the auditor's home page -- would otherwise
            # be recorded as a report. Require it to look like a document, or
            # to name an audit outright.
            heuristic = not (under_heading and not named
                             and not _looks_like_a_document(href))
            if span is not None:
                line_start = text.rfind("\n", 0, span[0]) + 1
                window = text[line_start:span[1]]
            else:
                window = text[max(0, m.start() - 300):m.end() + 300]
            out.append({
                "entry": PreviousAuditEntry(
                    auditor=_auditor_of(label, href),
                    date=_date_of(href),
                    url=href,
                ),
                "label": label,
                "href": href,
                "window": window,
                "heuristic": heuristic,
            })
    return out


def detect_linked_audits(repo: Path) -> list[PreviousAuditEntry]:
    """Prior-audit reports the target's own docs LINK to. (#3493)

    A link counts when its text or href names an audit, or when it sits just
    under a heading that does. The second is what catches the common phrasing:

        ## Performed Audits
        We did a security audit with Coinspect. The full report is available
        [here](https://.../Coinspect - Smart Contract Audit - Tempus.pdf).

    Recorded with the URL even when nothing is fetched.
    """
    out: list[PreviousAuditEntry] = []
    seen: set[str] = set()
    for cand in linked_audit_candidates(repo):
        if not cand["heuristic"] or cand["href"] in seen:
            continue
        seen.add(cand["href"])
        out.append(cand["entry"])
    return out


#: Extensions a linked *report* carries. A bare domain or a `/blog/` path under
#: an audit heading is a reference, not the report.
_DOC_SUFFIXES = (".pdf", ".md", ".html", ".htm", ".txt")


def _looks_like_a_document(href: str) -> bool:
    tail = href.split("?", 1)[0].split("#", 1)[0].lower()
    return tail.endswith(_DOC_SUFFIXES)


_DATE_IN_URL = re.compile(r"(20\d{2})[-_]?(0[1-9]|1[0-2])")


def _date_of(href: str) -> str:
    m = _DATE_IN_URL.search(href)
    return f"{m.group(1)}-{m.group(2)}" if m else ""


def _doc_files(repo: Path) -> list[Path]:
    out: list[Path] = []
    for pattern in _DOC_GLOBS:
        for path in sorted(repo.glob(pattern)):
            if path.is_file() and path.suffix.lower() in (".md", ".txt", ""):
                if path not in out:
                    out.append(path)
    return out


# ── retrieval + extraction (opt-in) ─────────────────────────────────────────


def extract_report_text(path: Path) -> str:
    """Plain text of a downloaded report, or ``""``. (#3493)

    ``pdftotext -layout`` first: it preserves the column alignment a findings
    table is written in, which is what makes the table parseable at all.
    ``pypdf`` is the fallback for a host without poppler; it loses the layout,
    so the table parse degrades to the id/title regex.
    """
    if path.suffix.lower() != ".pdf":
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
    if shutil.which("pdftotext"):
        try:
            proc = subprocess.run(
                ["pdftotext", "-layout", str(path), "-"],
                capture_output=True, text=True, timeout=120, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        from pypdf import PdfReader  # type: ignore[import-not-found]

        return "\n".join(
            page.extract_text() or "" for page in PdfReader(str(path)).pages
        )
    except Exception:
        return ""


#: `TEM-1`, `H-01`, `M-3`, `ISSUE-12` — the id column of a findings table.
_REPORT_FINDING_ID = r"[A-Z][A-Z0-9]{1,9}-\d{1,3}"

#: A findings-table row. `pdftotext -layout` renders the columns as runs of
#: whitespace, so the row is `Id  Title  Risk  Fixed` with the last two
#: optional -- firms differ on whether they carry a Fixed column.
_REPORT_ROW = re.compile(
    rf"^\s*({_REPORT_FINDING_ID})\s{{2,}}(.+?)"
    rf"(?:\s{{2,}}(Critical|High|Medium|Low|Informational|Info|None))?"
    rf"(?:\s{{2,}}(Fixed|Not\s+fixed|Open|Acknowledged|Mitigated|Partially\s+fixed))?"
    rf"\s*$",
    re.MULTILINE | re.IGNORECASE,
)

#: A `Fixed in PR #310` / `fixed in https://github.com/…/pull/331` reference.
_FIX_REF = re.compile(
    r"fixed\s+in\s+(?:PR\s*)?(#\d+|https?://\S+)", re.IGNORECASE,
)

_STATUS_MAP = {
    "fixed": "fixed", "partially fixed": "mitigated", "mitigated": "mitigated",
    "not fixed": "acknowledged", "open": "acknowledged",
    "acknowledged": "acknowledged",
}


def parse_report_findings(text: str, source: str) -> list[KnownIssueEntry]:
    """Findings-table rows of an extracted report. (#3493)

    Keyed on the `Id | Title | Risk | Fixed` layout, which is representative
    across firms. A row whose status says it was FIXED is the interesting one:
    it is what makes an incomplete fix visible as a regression against a paid,
    published issue rather than as an ordinary finding.
    """
    out: list[KnownIssueEntry] = []
    seen: set[str] = set()
    for m in _REPORT_ROW.finditer(text or ""):
        issue_id = m.group(1).strip()
        if issue_id in seen:
            continue
        title = " ".join((m.group(2) or "").split())
        # A row whose "title" is itself a heading word is the table header or a
        # page artefact, not a finding.
        if not title or title.lower() in ("title", "description", "issue"):
            continue
        seen.add(issue_id)
        raw_status = " ".join((m.group(4) or "").split()).lower()
        note = ""
        fix = _FIX_REF.search(m.group(0))
        if fix:
            note = f"fix reference: {fix.group(1)}"
        out.append(KnownIssueEntry(
            id=issue_id,
            title=title[:300],
            severity=(m.group(3) or "").strip().lower(),
            status=_STATUS_MAP.get(raw_status, ""),
            source=source,
            note=note,
        ))
    return out


# ── 0.5: a typed reading of each row's severity and status ─────────────────

#: Rows per request. One request per report is the design; a report with more
#: rows than this is split so a single state stays well under the cap.
_ROWS_PER_REQUEST = 40
#: A table header names these columns. The nearest one above a row is the
#: context that says which column is the severity and which the status.
_TABLE_HEADER = re.compile(
    r"\b(severity|risk|impact|status|fixed|resolution)\b", re.IGNORECASE)


def _row_context(lines: list[str], idx: int) -> str:
    """The table header above line *idx*, or the two lines before it."""
    for j in range(idx - 1, max(-1, idx - 40), -1):
        if _TABLE_HEADER.search(lines[j]) and not re.match(
                rf"^\s*{_REPORT_FINDING_ID}\b", lines[j]):
            return lines[j].strip()
    return " ".join(x.strip() for x in lines[max(0, idx - 2):idx])


def report_row_states(text: str, rows: list[KnownIssueEntry], source: str
                      ) -> list[tuple[dict, list[KnownIssueEntry]]]:
    """``(state, rows)`` per request: each row's text plus its header. Pure."""
    lines = (text or "").splitlines()
    first_line = {}
    for i, line in enumerate(lines):
        m = re.match(rf"^\s*({_REPORT_FINDING_ID})\b", line)
        if m and m.group(1) not in first_line:
            first_line[m.group(1)] = i
    out: list[tuple[dict, list[KnownIssueEntry]]] = []
    for k in range(0, len(rows), _ROWS_PER_REQUEST):
        chunk = rows[k:k + _ROWS_PER_REQUEST]
        state_rows = []
        for e in chunk:
            i = first_line.get(e.id)
            row = " ".join(lines[i].split()) if i is not None else e.title
            ctx = _row_context(lines, i) if i is not None else ""
            state_rows.append({"id": e.id, "row": row, "context": ctx})
        out.append(({"report": source, "rows": state_rows}, chunk))
    return out


def classify_report_rows(js: JevSession, text: str, rows: list[KnownIssueEntry],
                         source: str) -> None:
    """Fill each row's BLANK severity / status from two typed Choices. (#3739)

    The layout parser assumes an ``Id Title Risk Fixed`` table, so a report
    laid out any other way yields rows with the id and title but an empty
    severity and status, and those rows are exactly what p9's incomplete-fix
    detection keys on (#3493). The Choice fills only a blank: a value the
    layout parse read off the table is a reading of the document, not a guess,
    and it stands (the model's answer sits beside it in ``jev``). A
    low-confidence answer is recorded as ``unknown`` and fills nothing.
    """
    from audit_core.phases.p0_scoping import jev_p0

    sev_q = jev_p0.prior_severity_question()
    sta_q = jev_p0.prior_status_question()
    for state, chunk in report_row_states(text, rows, source):
        qs = {}
        consumers = {}
        for e in chunk:
            qs[f"severity:{e.id}"] = sev_q
            qs[f"status:{e.id}"] = sta_q
            consumers[f"severity:{e.id}"] = f"p0_scoping/scope.json#knownIssues[{e.id}].severity"
            consumers[f"status:{e.id}"] = f"p0_scoping/scope.json#knownIssues[{e.id}].status"
        res = js.ask(state, qs, consumers=consumers)
        if not res.ok:
            continue
        for e in chunk:
            for fld in ("severity", "status"):
                ans = res.get(f"{fld}:{e.id}")
                if ans is None:
                    continue
                label = ans.label(jev_p0.PRIOR_ROW_CONFIDENCE)
                current = getattr(e, fld)
                applied = not current and label != "unknown"
                e.jev[fld] = jev_p0.stamp(ans, current, value=label, applied=applied)
                if applied:
                    setattr(e, fld, label)


def fetch_linked_issues(
    audits: list[PreviousAuditEntry],
    *,
    fetch: bool | None = None,
    timeout: int = 60,
    js: JevSession | None = None,
) -> tuple[list[KnownIssueEntry], list[str]]:
    """``(known issues, limitations)`` from the linked reports. (#3493)

    *js* is the Phase-0 Jev session: when it is enabled, each parsed row's
    blank severity and status are read by :func:`classify_report_rows` (0.5).

    A no-op returning ``([], [reason])`` unless retrieval is enabled -- see the
    module docstring. Every failure records the URL so the operator can fetch
    it by hand; none of them leaves the gap unstated.
    """
    if not audits:
        return [], []
    urls = [a.url for a in audits if a.url]
    if not urls:
        return [], []
    if not fetch_enabled(fetch):
        return [], [
            f"{len(urls)} prior audit report(s) linked but not retrieved "
            f"(retrieval is opt-in via {FETCH_ENV_VAR}=1, because the URL comes "
            f"from the audit target): {', '.join(urls[:3])}"
        ]
    if not shutil.which("curl"):
        return [], [f"curl not on PATH, so {len(urls)} linked report(s) could "
                    f"not be retrieved: {', '.join(urls[:3])}"]

    import tempfile

    issues: list[KnownIssueEntry] = []
    limits: list[str] = []
    with tempfile.TemporaryDirectory(prefix="audit-core-prior-") as tmp:
        for i, url in enumerate(urls):
            dest = Path(tmp) / f"report-{i}{_suffix_of(url)}"
            try:
                proc = subprocess.run(
                    ["curl", "-sSL", "--max-time", str(timeout),
                     "--max-filesize", "50000000", "-o", str(dest), url],
                    capture_output=True, text=True, timeout=timeout + 30,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                limits.append(f"retrieving {url} failed: {exc}")
                continue
            if proc.returncode != 0 or not dest.is_file():
                limits.append(
                    f"retrieving {url} failed (curl exit {proc.returncode}); "
                    f"fetch it by hand and re-run")
                continue
            text = extract_report_text(dest)
            if not text.strip():
                limits.append(
                    f"{url} was retrieved but no text could be extracted "
                    f"(install poppler's pdftotext, or pypdf)")
                continue
            found = parse_report_findings(text, url)
            if found and js is not None and js.enabled:
                classify_report_rows(js, text, found, url)
            if not found:
                limits.append(
                    f"{url} was retrieved and read, but no findings table was "
                    f"recognised, so its issues are UNKNOWN rather than none")
                continue
            issues.extend(found)
    return issues, limits


def _suffix_of(url: str) -> str:
    tail = url.split("?", 1)[0].split("#", 1)[0].lower()
    for suffix in _DOC_SUFFIXES:
        if tail.endswith(suffix):
            return suffix
    return ".pdf"
