"""Automated ``p0`` ``engagement_airgap`` Noesis KB initialization (BASANOS-214).

Creates an isolated per-engagement Knowledge Base ``kb_audit_<engagement_id>``:
- ``custody_class = "engagement_airgap"``
- ``live_network = False``
- Ingests target RFCs, ADRs, whitepapers, READMEs, and OpenAPI specifications
  with ``INV-01`` SHA-256 UTF-8 character spans ``(char_start, char_end, span_sha256)``.
- Refuses any live network egress or export to ``Public garden`` (or any custody
  class outside ``engagement_airgap``) fail-closed via
  :class:`CustodyLatticeViolation` (``code = "custody_lattice_violation"``).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CUSTODY_ENGAGEMENT_AIRGAP = "engagement_airgap"
_ALLOWED_CUSTODY_TARGETS = frozenset({CUSTODY_ENGAGEMENT_AIRGAP})
_SAFE_ENGAGEMENT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$")

_DOC_GLOBS: tuple[str, ...] = (
    "*.md",
    "*.txt",
    "*.rst",
    "*openapi*.yaml",
    "*openapi*.yml",
    "*openapi*.json",
    "*swagger*.yaml",
    "*swagger*.yml",
    "*swagger*.json",
)
_SKIP_DIRS = frozenset({
    "third_party", "vendor", "node_modules", "lib", ".git", "target", "build",
    "dist", ".venv", "venv", "__pycache__",
})


class CustodyLatticeViolation(PermissionError):
    """Fail-closed error raised on illegal egress or custody-class export."""

    code: str = "custody_lattice_violation"

    def __init__(self, message: str) -> None:
        super().__init__(f"{self.code}: {message}")


@dataclass(frozen=True, slots=True)
class Inv01Span:
    """One ``INV-01`` normative document span anchored by SHA-256 UTF-8 char offsets."""

    span_id: str
    doc_path: str
    doc_kind: str
    char_start: int
    char_end: int
    line_start: int
    line_end: int
    doc_sha256: str
    span_sha256: str
    text: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "spanId": self.span_id,
            "docPath": self.doc_path,
            "docKind": self.doc_kind,
            "charStart": self.char_start,
            "charEnd": self.char_end,
            "lineStart": self.line_start,
            "lineEnd": self.line_end,
            "docSha256": self.doc_sha256,
            "spanSha256": self.span_sha256,
            "text": self.text,
        }


def _classify_doc(rel: str) -> str:
    low = rel.lower()
    if "openapi" in low or "swagger" in low:
        return "openapi"
    if "adr" in low:
        return "adr"
    if "rfc" in low:
        return "rfc"
    if "whitepaper" in low or "paper" in low or "spec" in low:
        return "whitepaper_or_spec"
    return "doc"


def _discover_normative_docs(repo: Path) -> list[Path]:
    repo = Path(repo)
    found: set[Path] = set()
    for pattern in _DOC_GLOBS:
        for p in repo.rglob(pattern):
            if not p.is_file():
                continue
            parts = p.relative_to(repo).parts
            if any(part in _SKIP_DIRS for part in parts[:-1]):
                continue
            found.add(p)
    return sorted(found, key=lambda p: p.relative_to(repo).as_posix())


def _chunk_inv01_spans(rel: str, text: str) -> list[Inv01Span]:
    """Split *text* into deterministic paragraph/section spans with exact UTF-8 char offsets."""
    doc_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    kind = _classify_doc(rel)
    spans: list[Inv01Span] = []

    # Split on blank lines or markdown headings while keeping exact character offsets
    cursor = 0
    n = len(text)
    idx = 0
    while cursor < n:
        # Advance past leading blank lines
        while cursor < n and text[cursor] in "\r\n":
            cursor += 1
        if cursor >= n:
            break
        # Find next double newline or heading boundary
        next_sep = text.find("\n\n", cursor)
        end = n if next_sep < 0 else next_sep
        chunk = text[cursor:end]
        if chunk.strip():
            idx += 1
            line_start = text.count("\n", 0, cursor) + 1
            line_end = text.count("\n", 0, end) + 1
            span_sha = hashlib.sha256(chunk.encode("utf-8")).hexdigest()
            spans.append(Inv01Span(
                span_id=f"inv01:{doc_sha[:12]}:{cursor}:{end}",
                doc_path=rel,
                doc_kind=kind,
                char_start=cursor,
                char_end=end,
                line_start=line_start,
                line_end=line_end,
                doc_sha256=doc_sha,
                span_sha256=span_sha,
                text=chunk,
            ))
        cursor = end + 2 if next_sep >= 0 else n
    return spans


class AirgapKnowledgeBase:
    """Isolated ``engagement_airgap`` KB backed by local SQLite storage (`0600`)."""

    def __init__(
        self,
        engagement_id: str,
        db_path: Path,
        *,
        custody_class: str = CUSTODY_ENGAGEMENT_AIRGAP,
        live_network: bool = False,
    ) -> None:
        if not _SAFE_ENGAGEMENT_ID.match(engagement_id):
            raise ValueError(f"invalid engagement_id: {engagement_id!r}")
        if custody_class != CUSTODY_ENGAGEMENT_AIRGAP:
            raise CustodyLatticeViolation(
                f"audit KB must use custody_class={CUSTODY_ENGAGEMENT_AIRGAP!r}, "
                f"refusing {custody_class!r}"
            )
        if live_network:
            raise CustodyLatticeViolation(
                "live_network=True is forbidden for engagement_airgap audit KBs"
            )
        self.engagement_id = engagement_id
        self.kb_name = f"kb_audit_{engagement_id}"
        self.db_path = Path(db_path)
        self.custody_class = CUSTODY_ENGAGEMENT_AIRGAP
        self.live_network = False
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path))
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS kb_metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS inv01_spans (
                    span_id TEXT PRIMARY KEY,
                    doc_path TEXT NOT NULL,
                    doc_kind TEXT NOT NULL,
                    char_start INTEGER NOT NULL,
                    char_end INTEGER NOT NULL,
                    line_start INTEGER NOT NULL,
                    line_end INTEGER NOT NULL,
                    doc_sha256 TEXT NOT NULL,
                    span_sha256 TEXT NOT NULL,
                    text TEXT NOT NULL
                );
                """
            )
            conn.executemany(
                "INSERT OR REPLACE INTO kb_metadata(key, value) VALUES (?, ?)",
                [
                    ("kb_name", self.kb_name),
                    ("engagement_id", self.engagement_id),
                    ("custody_class", self.custody_class),
                    ("live_network", "false"),
                ],
            )

    def ingest_document(self, rel_path: str, text: str) -> list[Inv01Span]:
        """Ingest one UTF-8 document with deterministic ``INV-01`` character spans."""
        spans = _chunk_inv01_spans(rel_path, text)
        with self._connect() as conn:
            conn.executemany(
                """
                INSERT OR REPLACE INTO inv01_spans(
                    span_id, doc_path, doc_kind, char_start, char_end,
                    line_start, line_end, doc_sha256, span_sha256, text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        s.span_id, s.doc_path, s.doc_kind, s.char_start, s.char_end,
                        s.line_start, s.line_end, s.doc_sha256, s.span_sha256, s.text,
                    )
                    for s in spans
                ],
            )
        return spans

    def ingest_repository(
        self, repo: Path, extra_docs: Iterable[Path] = ()
    ) -> dict[str, Any]:
        """Ingest all discovered RFCs, ADRs, whitepapers, and OpenAPI specs from *repo*."""
        repo = Path(repo)
        docs = _discover_normative_docs(repo)
        for extra in extra_docs:
            ep = Path(extra)
            if ep.is_file() and ep not in docs:
                docs.append(ep)

        ingested_files: list[str] = []
        total_spans = 0
        for path in docs:
            try:
                rel = path.relative_to(repo).as_posix()
            except ValueError:
                rel = path.name
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            spans = self.ingest_document(rel, text)
            ingested_files.append(rel)
            total_spans += len(spans)

        return {
            "kbName": self.kb_name,
            "dbPath": str(self.db_path),
            "custodyClass": self.custody_class,
            "liveNetwork": self.live_network,
            "ingestedFiles": ingested_files,
            "totalSpans": total_spans,
        }

    def list_spans(self) -> list[Inv01Span]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT span_id, doc_path, doc_kind, char_start, char_end,
                       line_start, line_end, doc_sha256, span_sha256, text
                FROM inv01_spans
                ORDER BY doc_path, char_start
                """
            ).fetchall()
        return [Inv01Span(*r) for r in rows]

    def query_claims(self, query: str, *, limit: int = 10) -> list[Inv01Span]:
        """Offline lexical lookup over ingested ``INV-01`` spans."""
        terms = [t.lower() for t in re.findall(r"[A-Za-z0-9_]+", query) if len(t) >= 2]
        if not terms:
            return self.list_spans()[:limit]
        scored: list[tuple[int, Inv01Span]] = []
        for span in self.list_spans():
            hay = (span.doc_path + " " + span.text).lower()
            score = sum(hay.count(t) for t in terms)
            if score > 0:
                scored.append((score, span))
        scored.sort(key=lambda item: (-item[0], item[1].doc_path, item[1].char_start))
        return [s for _, s in scored[:limit]]

    @staticmethod
    def verify_span(span: Inv01Span, source_text: str) -> bool:
        """Verify ``INV-01`` integrity: exact UTF-8 slice matches ``span.span_sha256``."""
        sliced = source_text[span.char_start : span.char_end]
        digest = hashlib.sha256(sliced.encode("utf-8")).hexdigest()
        return digest == span.span_sha256

    # ── Fail-Closed Custody Lattice Enforcement ──────────────────────────────

    def request_live_egress(self, url: str) -> None:
        """Always refuses live network egress from an ``engagement_airgap`` KB."""
        raise CustodyLatticeViolation(
            f"live network egress to {url!r} refused: {self.kb_name} has live_network=false "
            f"and custody_class={self.custody_class!r}"
        )

    def export_to(self, target_custody: str, dest: Path | None = None) -> Path:
        """Export KB data ONLY to an allowed custody target; fail closed on ``Public garden``."""
        normalized = target_custody.strip().lower().replace(" ", "_")
        if normalized not in _ALLOWED_CUSTODY_TARGETS:
            raise CustodyLatticeViolation(
                f"export from {self.custody_class!r} ({self.kb_name}) to "
                f"{target_custody!r} is forbidden by the custody lattice"
            )
        if dest is None:
            raise ValueError("dest path is required for allowed engagement_airgap export")
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "kbName": self.kb_name,
            "custodyClass": self.custody_class,
            "liveNetwork": self.live_network,
            "spans": [s.to_dict() for s in self.list_spans()],
        }
        dest.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return dest


def init_engagement_airgap_kb(
    engagement_id: str,
    repo: Path,
    output_dir: Path,
    *,
    extra_docs: Iterable[Path] = (),
) -> tuple[AirgapKnowledgeBase, dict[str, Any]]:
    """Initialize ``kb_audit_<engagement_id>.duckdb`` under *output_dir* and ingest target docs."""
    p0_dir = Path(output_dir) / "p0_scoping"
    p0_dir.mkdir(parents=True, exist_ok=True)
    db_path = p0_dir / f"kb_audit_{engagement_id}.duckdb"
    kb = AirgapKnowledgeBase(
        engagement_id=engagement_id,
        db_path=db_path,
        custody_class=CUSTODY_ENGAGEMENT_AIRGAP,
        live_network=False,
    )
    summary = kb.ingest_repository(repo, extra_docs=extra_docs)
    manifest_path = p0_dir / f"kb_audit_{engagement_id}.manifest.json"
    manifest_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return kb, summary
