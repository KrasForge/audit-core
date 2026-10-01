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
from dataclasses import dataclass
from pathlib import Path

from audit_core import jev
from audit_core.jev import Answer, Choice, Noul
from audit_core.models import KnownIssueEntry, PreviousAuditEntry

__all__ = [
    "detect_linked_audits", "extract_report_text", "parse_report_findings",
    "fetch_enabled", "fetch_linked_issues", "FETCH_ENV_VAR",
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


def detect_linked_audits(repo: Path) -> list[PreviousAuditEntry]:
    """Prior-audit reports the target's own docs LINK to. (#3493)

    A link counts when its text or href names an audit, or when it sits just
    under a heading that does. The second is what catches the common phrasing:

        ## Performed Audits
        We did a security audit with Coinspect. The full report is available
        [here](https://.../Coinspect - Smart Contract Audit - Tempus.pdf).

    Recorded with the URL even when nothing is fetched.
    """
    return [_linked_entry(c) for c in _link_candidates(repo) if c.accepted]


@dataclass(frozen=True, slots=True)
class _LinkCandidate:
    """A README link the regex considered, and whether it accepted it."""

    label: str
    href: str
    #: The link and up to :data:`_HEADING_WINDOW` characters before it: the
    #: same neighbourhood the heading test reads.
    context: str
    accepted: bool


def _linked_entry(c: _LinkCandidate) -> PreviousAuditEntry:
    return PreviousAuditEntry(
        auditor=_auditor_of(c.label, c.href), date=_date_of(c.href), url=c.href)


def _link_candidates(repo: Path) -> list[_LinkCandidate]:
    """Every link under an audit heading or naming an audit, in document order.

    ``accepted`` is the regex verdict :func:`detect_linked_audits` returns. The
    rejected ones are kept only for the typed-model pass (#3736), which may
    admit one on a confident answer; a keyless run never reads them.
    """
    out: list[_LinkCandidate] = []
    seen: set[str] = set()
    seen_rejected: set[str] = set()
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
            under_heading = any(s <= m.start() < e for s, e in spans)
            named = bool(_AUDIT_LINK.search(label) or _AUDIT_LINK.search(href))
            if not (under_heading or named):
                continue
            # A link under an audit heading that is plainly something else --
            # a badge, a CI status, the auditor's home page -- would otherwise
            # be recorded as a report. Require it to look like a document, or
            # to name an audit outright.
            accepted = not (under_heading and not named
                            and not _looks_like_a_document(href))
            if href in seen or (not accepted and href in seen_rejected):
                continue
            (seen if accepted else seen_rejected).add(href)
            context = text[max(0, m.start() - _HEADING_WINDOW):m.end()]
            out.append(_LinkCandidate(label, href, context, accepted))
    return out


# ── typed-model consumers (Jev): 0.3, 0.4, 0.5 ─────────────────────────────
# One question definition for "is this an audit report?", asked of a vendored
# file (0.3, scope_recon) and of a README link (0.4, here), so the two cannot
# drift apart. (#3732, #3736)

AUDIT_REPORT = Noul(
    "Is this document, or the document this link points at, a security audit "
    "report on the code (a review by an audit firm or a contest, with "
    "findings), rather than a design document, a specification, a threat "
    "model, a coverage report or a firm's home page?",
    true="a security audit report",
    false="not an audit report",
)

#: The firms the filename hints know, plus the two honest non-answers.
def audit_firm_question() -> Choice:
    from audit_core.phases.p0_scoping.scope_recon import _AUDITOR_HINTS

    firms = list(dict.fromkeys(_AUDITOR_HINTS.values()))
    return Choice.of("Which firm or contest platform produced this audit report?",
                     [*firms, "other", "unknown"])


def firm_from_answer(answer: Answer | None) -> str:
    """The firm a confident Choice names, or ``""`` (never a guess)."""
    label = jev.choice_label(answer)
    return "" if label in ("unknown", "other") else label


def jev_screen_linked_audits(
    repo: Path, entries: list[PreviousAuditEntry], output_dir: Path,
) -> tuple[list[PreviousAuditEntry], list[str]]:
    """Ask the 0.3 question about every candidate link. (#3736)

    Returns ``(entries, limitations)``. A regex-accepted link is dropped only on
    a confident "not an audit report"; a regex-rejected link is admitted only on
    a confident "is one". An unsure answer changes nothing and, for a link the
    regex rejected, is named in *limitations* rather than asserted either way.
    The regex verdict is kept on the entry as ``heuristicValue``.
    """
    candidates = _link_candidates(repo)
    accepted_urls = {c.href for c in candidates if c.accepted}
    candidates = [c for c in candidates if c.accepted or c.href not in accepted_urls]
    if not candidates:
        return entries, []
    reqs = [({"linkText": c.label, "href": c.href, "context": c.context},
             {"isAuditReport": AUDIT_REPORT},
             f"p0_scoping/scope.json#previousAudits[url={c.href}].jev")
            for c in candidates]
    results = jev.Session(output_dir, "p0").ask_many(reqs)
    by_url = {e.url: e for e in entries if e.url}
    out: list[PreviousAuditEntry] = []
    limits: list[str] = []
    dropped: list[str] = []
    for c, r in zip(candidates, results, strict=True):
        a = r.get("isAuditReport")
        state = jev.noul_state(a)
        entry = by_url.get(c.href)
        if c.accepted:
            if entry is None:
                continue
            if a is not None:
                entry.jev["isAuditReport"] = a.record(
                    state=state, heuristicValue="audit-report")
            if state == "no":
                dropped.append(c.href)
                continue
            out.append(entry)
        elif state == "yes" and a is not None:
            new = _linked_entry(c)
            new.jev["isAuditReport"] = a.record(state=state, heuristicValue="not-a-report")
            out.append(new)
        elif state == "unknown" and a is not None:
            limits.append(
                f"the typed model could not tell whether {c.href} is a prior "
                f"audit report, so it is not listed")
    # Entries the candidate walk did not see (none today) are kept as they were.
    out += [e for e in entries if e.url not in {c.href for c in candidates}]
    if dropped:
        limits.append(
            f"{len(dropped)} linked document(s) the README regex read as audit "
            f"reports were dropped on a confident typed-model answer: "
            f"{', '.join(dropped[:3])}")
    return out, limits


# ── 0.5: severity and status of a prior-report row (#3739) ─────────────────

REPORT_SEVERITIES = ("critical", "high", "medium", "low", "informational", "unknown")
REPORT_STATUSES = ("fixed", "mitigated", "acknowledged", "unknown")

_ROW_QUESTIONS = {
    "severity": Choice.of(
        "What severity does the report assign to this finding row?", REPORT_SEVERITIES),
    "status": Choice.of(
        "What is this finding's fix status according to the report: fixed, "
        "mitigated (partially fixed), or acknowledged (not fixed)?", REPORT_STATUSES),
}

#: Lines of the report above a row sent with it: the table header, or the
#: paragraph that introduces the finding.
_ROW_CONTEXT_LINES = 4


def _row_context(text: str, issue_id: str) -> str:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if re.match(rf"^\s*{re.escape(issue_id)}\b", line):
            return "\n".join(lines[max(0, i - _ROW_CONTEXT_LINES):i + 2])
    return ""


def jev_fill_report_rows(
    text: str, entries: list[KnownIssueEntry], output_dir: Path,
) -> list[KnownIssueEntry]:
    """Fill a row's BLANK severity / status from two Choices. (#3739)

    The table-layout parse stays the source of the id and title, and any
    severity or status it read is never overwritten: the model answers only
    where the layout gave nothing, and an unsure answer leaves the field blank.
    The layout value is recorded beside the answer as ``heuristicValue``.
    """
    reqs, rows = [], []
    for e in entries:
        ctx = _row_context(text, e.id)
        if not ctx:
            continue
        reqs.append(({"row": ctx, "id": e.id, "title": e.title}, _ROW_QUESTIONS,
                     f"p0_scoping/scope.json#knownIssues[{e.source}#{e.id}].jev"))
        rows.append(e)
    if not reqs:
        return entries
    for e, r in zip(rows, jev.Session(output_dir, "p0").ask_many(reqs), strict=True):
        for field_name in ("severity", "status"):
            a = r.get(field_name)
            if a is None:
                continue
            current = getattr(e, field_name)
            label = jev.choice_label(a)
            e.jev[field_name] = a.record(heuristicValue=current)
            if not current and label != "unknown":
                setattr(e, field_name, label)
    return entries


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


def fetch_linked_issues(
    audits: list[PreviousAuditEntry],
    *,
    fetch: bool | None = None,
    timeout: int = 60,
    output_dir: Path | None = None,
) -> tuple[list[KnownIssueEntry], list[str]]:
    """``(known issues, limitations)`` from the linked reports. (#3493)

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
            if found and output_dir is not None and jev.enabled():
                found = jev_fill_report_rows(text, found, output_dir)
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
