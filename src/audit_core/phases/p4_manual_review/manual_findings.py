"""
Phase 4C — Manual Findings Collection (Human-in-the-Loop)

Accepts structured findings from the auditor (via MCP tools or CLI) and
persists them to the four Phase 4 output artifacts:

  - findings.json          — confirmed findings from all 14 review lanes
  - suspicious-sites.json  — not-yet-confirmed code locations for further testing
  - exploit-candidates.json — findings promoted for Phase 6 PoC construction
  - untested-invariants.json — invariants needing Phase 5 dynamic testing

Each function loads the existing artifact (if any), merges the new entry,
and writes back.  IDs are auto-generated when omitted.

That load → merge → write is run under an exclusive
:func:`~audit_core.filelock.artifact_lock` on the artifact.  Phase 4 dispatches
its review lanes **in parallel**, and every lane holds exactly these four
recorders, so two lanes finishing together would otherwise both read N records,
each append one, and each write N+1 — one finding silently gone, the file still
valid JSON, no error anywhere.  The lock also covers id allocation, so two
concurrent ``add_finding`` calls cannot both mint ``F-007``. (#3300)

That lock is a **per-host** primitive, so it covers parallel lanes on one
machine and nothing else.  Lanes in separate containers against a network-backed
store are not serialised by it at all, and the same read-modify-write would drop
findings there silently.  Each recorder therefore takes a ``lane_shard``: when
set, the record goes to that lane's own shard file — a path no other writer
touches — and :func:`~audit_core.phases.p4_manual_review.finding_shards.merge_lane_shards`
folds every shard back in afterwards as the single writer, allocating the ids
once.  The same routing happens *automatically* when
:func:`~audit_core.filelock.store_locking` reports the store cannot serialise
writers at all, because sharding is strictly better than both alternatives
there: a lost update loses the auditor's finding, and refusing to record loses
it too. (#3330)

Each public recorder is therefore a thin router over a private ``_*_locked``
twin that holds the real body.  The router takes ``**kwargs`` rather than
restating the recorder's parameter list, which costs a caller's static signature
check and buys the one thing that matters more here: a field added to
``add_finding`` cannot be silently absent from the wrapper.  A parameter list
copied in two places is the same drift this file's history is made of.
"""

from __future__ import annotations

import functools
import json
from collections.abc import Callable
from dataclasses import asdict, fields
from pathlib import Path
from typing import Concatenate, ParamSpec, TypeVar

from audit_core import lineage
from audit_core.artifact_io import atomic_write_text, write_text
from audit_core.exploit_chaining import (
    OFF_LADDER_LABELS,
    SEVERITY_ALIASES,
    canonical_severity,
)
from audit_core.filelock import artifact_lock
from audit_core.models import (
    Finding,
    ManualFindings,
    ReviewExploitCandidate,
    ReviewExploitCandidates,
    SuspiciousSite,
    SuspiciousSites,
    UntestedInvariant,
    UntestedInvariants,
)

PHASE = "4C"

P = ParamSpec("P")
T = TypeVar("T")


# ── helpers ─────────────────────────────────────────────────────────────


class UnreadableArtifactError(ValueError):
    """The shared artefact is corrupt. Nothing is wrong with the new record."""


def _refuse_to_overwrite(path: Path, text: str, reason: str) -> ValueError:
    """Back ``path`` up to ``<name>.corrupt`` and build a ``ValueError`` refusing
    to overwrite it.

    Shared by the two corruption cases in :func:`_load` — a JSON decode error and a
    valid-but-non-object top-level value (e.g. a bare ``[]``) — either of which
    would otherwise let the next ``add_*`` rebuild from empty and ``_save`` clobber
    every prior confirmed finding. Backing the bytes up makes the loss visible and
    recoverable rather than silent. (#1082 / #1923)
    """
    backup = path.with_name(path.name + ".corrupt")
    try:
        write_text(backup, text)
    except OSError:
        backup = None  # type: ignore[assignment]
    return UnreadableArtifactError(
        f"{path} {reason}; "
        + (f"backed it up to {backup} and " if backup else "")
        + "refusing to overwrite it. Restore or fix the file, then retry."
    )


def _load(path: Path) -> dict:
    """Load a JSON *object* file, returning ``{}`` only when it does not exist.

    Corruption is never swallowed: findings.json is the auditor's work product, and
    silently returning ``{}`` would make the next ``add_*`` rebuild from empty and
    ``_save`` overwrite every prior confirmed finding. Both a decode error and a
    valid-but-non-object top level (e.g. a top-level ``[]``, which would otherwise
    crash the caller with a raw ``AttributeError`` on ``raw.get(...)``) are treated
    as corruption: back the file up and raise. (#1082 / #1923)
    """
    if not path.exists():
        return {}
    text = path.read_text()  # OSError propagates — never silently drop data
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise _refuse_to_overwrite(path, text, f"is not valid JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise _refuse_to_overwrite(
            path, text, f"top-level JSON is a {type(data).__name__}, not an object",
        )
    return data


def _load_rows(raw: dict, key: str, path: Path) -> list:
    """Return ``raw[key]`` as a list of records, treating any other shape as
    corruption.

    :func:`_load`'s contract stopped at the *top level*, so a present-but-non-list
    record collection slipped straight through to ``list(existing)`` in
    :func:`_upsert_raw`: ``{"findings": null}`` raised a bare ``TypeError`` out of
    the MCP tool with no backup taken, and a dict or a string was silently
    shredded into its keys / characters and written back over the auditor's
    records. Absent or ``null`` is the legitimate "nothing recorded yet" case and
    degrades to ``[]``; anything else is corruption and routes through the same
    back-up-and-refuse path as a bad top level. (#2372)
    """
    rows = raw.get(key)
    if rows is None:
        return []
    if isinstance(rows, list):
        return rows
    try:
        text = path.read_text()
    except OSError:
        # Unreadable on the re-read — back up the parsed form so the prior
        # records are still recoverable rather than skipping the backup.
        text = json.dumps(raw, indent=2)
    raise _refuse_to_overwrite(
        path, text, f"'{key}' is a {type(rows).__name__}, not an array",
    )


def _save(path: Path, data: dict) -> None:
    """Persist ``data`` atomically.

    Write a sibling temp file, flush+fsync, then ``os.replace()`` (atomic on both
    POSIX and Windows). A crash mid-write can only leave the *temp* file partial —
    the prior artifact (the auditor's work product) is replaced whole or not at
    all, never truncated in place as ``path.write_text`` would. (#1923)
    """
    atomic_write_text(path, json.dumps(data, indent=2) + "\n")


def _observed_max(prefix: str, existing: list) -> int:
    """Highest numeric suffix among the ``prefix``-prefixed ids *currently present*.

    Tolerates a present-but-null ``id`` (``{"id": null}``) and non-dict entries in a
    malformed / hand-edited artifact rather than crashing on ``None.startswith``. (#1923)
    """
    max_n = 0
    for entry in existing:
        if not isinstance(entry, dict):
            continue
        eid = entry.get("id") or ""
        if isinstance(eid, str) and eid.startswith(prefix):
            try:
                max_n = max(max_n, int(eid[len(prefix):]))
            except ValueError:
                pass
    return max_n


def _seq_floor(raw: dict, key: str) -> int:
    """The persisted "next sequence number to issue" high-water mark (#2428).

    Hand-edited artifacts are the norm here, so an absent, null, boolean,
    negative or non-integer value degrades to 1 (fall back to the observed ids)
    rather than raising.
    """
    value = raw.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return 1
    return value


def _bump_seq_floor(prefix: str, rows: list, floor: int) -> int:
    """Carry the id high-water mark forward — never downward. (#2428)"""
    return max(floor, _observed_max(prefix, rows) + 1)


def _next_id(prefix: str, existing: list, floor: int = 1) -> str:
    """Generate the next sequential ID like ``F-001``, ``S-001``.

    ``floor`` is the persisted monotonic high-water mark (:func:`_seq_floor`).
    Deriving the sequence number from the ids *currently present* alone meant
    deleting the highest-numbered finding by hand made the next ``add_finding``
    reissue that id — silently re-pointing any stale ``exploit-candidates.json`` /
    ``triaged-findings.json`` / report reference at an unrelated bug instead of
    leaving a detectably dangling reference. (#2428)
    """
    return f"{prefix}{max(_observed_max(prefix, existing) + 1, floor):03d}"


def _match_index(existing: list, key_fields: tuple[str, ...], target: tuple) -> int | None:
    """Index of the first *dict* entry whose ``key_fields`` equal ``target``, else None.

    Used for idempotent upserts so an MCP retry or lane re-run updates the existing
    record in place instead of appending a duplicate. Non-dict entries are skipped
    rather than crashing the comparison. (#1084 / #1923)
    """
    for i, entry in enumerate(existing):
        if not isinstance(entry, dict):
            continue
        if tuple(entry.get(f) for f in key_fields) == target:
            return i
    return None


def _upsert_raw(existing: list, fields: dict, idx: int | None) -> list:
    """Key-preserving upsert — the one shared merge for every Phase-4 persist path.

    Overlays ``fields`` onto the *raw* existing dict at ``idx`` so any key not in
    ``fields`` — e.g. a #1292 ``lineage`` trail or other enrichment that is not a
    dataclass field — survives the load → modify → save round-trip; or appends
    ``fields`` when ``idx`` is None. Records are never rebuilt from the dataclass
    (which is what silently dropped unknown keys before). Non-dict rows are left in
    place, index-aligned with :func:`_match_index`. (#1923 / #1924)
    """
    rows = list(existing)
    if idx is not None and 0 <= idx < len(rows) and isinstance(rows[idx], dict):
        rows[idx] = {**rows[idx], **fields}
    else:
        rows.append(dict(fields))
    return rows


def _rows_to_models(rows: list, model: type) -> list:
    """Build typed models from raw rows for a function's return value, keeping only
    each model's own fields. The *persisted* artifact retains the full raw rows
    (including unknown keys); this typed view necessarily cannot."""
    field_names = model.__dataclass_fields__  # type: ignore[attr-defined]
    return [
        model(**{k: e[k] for k in field_names if k in e})
        for e in rows
        if isinstance(e, dict)
    ]


def _under_artifact_lock(
    filename: str,
) -> Callable[[Callable[Concatenate[Path, P], T]], Callable[Concatenate[Path, P], T]]:
    """Run a recorder's whole load → merge → save under an exclusive file lock.

    Applied as a decorator so the critical section is declared next to the
    function it protects and the bodies below stay a straight-line read-modify-
    write.  The lock name is derived from the recorder's ``output_dir`` argument
    and the artifact it owns.

    Lock ordering: :func:`promote_to_exploit_candidate` holds
    ``exploit-candidates.json`` and then takes ``findings.json`` for its
    back-annotation.  Nothing takes those two in the opposite order, so the pair
    cannot deadlock. (#3300)
    """

    def deco(fn: Callable[Concatenate[Path, P], T]) -> Callable[Concatenate[Path, P], T]:
        @functools.wraps(fn)
        def wrapper(output_dir: Path, *args: P.args, **kwargs: P.kwargs) -> T:
            with artifact_lock(Path(output_dir) / filename):
                return fn(output_dir, *args, **kwargs)

        return wrapper

    return deco


def shard_route(output_dir: Path, lane_shard: str) -> str:
    """The lane whose shard is left for the merge, or ``""`` to fold it now.

    Every record goes through a shard either way. This decides who folds it:
    the recorder as it returns, or ``merge_lane_shards`` after the join.

    Two ways in.  An explicit *lane_shard* is a caller that knows its lanes are
    distributed — nothing can detect that from inside one container, so it has
    to be said.  The second is the store answering that it cannot serialise
    writers at all (no ``fcntl``, or a mount whose ``flock`` does nothing): there
    the shared-artefact path is a guaranteed silent lost update, so the record is
    routed to a shard under a synthetic lane rather than raced.  Sharding beats
    both alternatives — losing the auditor's finding to a race and refusing to
    record it are the same loss. (#3330)
    """
    if lane_shard:
        return lane_shard
    from audit_core.filelock import store_locking

    if store_locking(Path(output_dir) / "findings.json").serialises:
        return ""
    return _UNSERIALISED_LANE


#: The lane a record is filed under when the *store* forced the shard rather
#: than the caller.  Named so the merge report says why it exists.
_UNSERIALISED_LANE = "store-cannot-serialise-writers"


def _shard_note(lane: str, path: Path) -> str:
    return (
        f"recorded to the lane shard {path} under lane '{lane}'. Ids are "
        f"allocated by `merge-lane-shards` (MCP `merge_lane_shards`), which "
        f"runs once after the lanes join and is the only writer of the shared "
        f"artefacts."
    )


def _shard_rows(output_dir: Path, lane: str, kind: str) -> list[dict]:
    """This lane's shard rows for *kind*, as plain dicts.

    Returned in place of the shared artefact's contents so a lane sees exactly
    what it has recorded.  The rows carry ``localId`` and no ``id``: a lane
    cannot know the global sequence, and handing it a plausible-looking ``F-003``
    that the merge will not honour is worse than handing it nothing.
    """
    from audit_core.phases.p4_manual_review.finding_shards import (
        read_shard,
        shard_path,
    )

    shard = read_shard(shard_path(Path(output_dir), lane))
    if shard is None:
        return []
    return [
        {**dict(r.fields), "localId": r.localId}
        for r in shard.records if r.kind == kind
    ]


# ── public API ──────────────────────────────────────────────────────────


def _overlay(model_cls: type, supplied: dict, *, fid: str, is_new: bool) -> dict:
    """The fields to write for an upsert: only what the caller actually supplied.

    ``asdict(Model(**supplied))`` always contains *every* field, so overlaying it
    onto an existing row reset each value the caller omitted back to its
    signature default — most damagingly ``status`` back to "open" and
    ``needsPoc``/``needsFuzz``/``needsFormal`` back to False, plus
    ``lane``/``hypothesis``/``riskCluster``/``description``. A re-touch that
    meant to change one field silently wiped the rest.

    On the **append** path the row must still be complete, so the dataclass
    fills the remainder; on the **update** path only the supplied keys overlay.
    Callers signal "not supplied" with ``None``. (#2351)
    """
    clean = {k: v for k, v in supplied.items() if v is not None}
    if is_new:
        return asdict(model_cls(id=fid, **clean)) if "id" in {
            f.name for f in fields(model_cls)
        } else asdict(model_cls(**clean))
    return {"id": fid, **clean}





#: The severity ladder every recorder writes onto. p7 keys off it, so a value
#: outside the enum is a data error, not free-form text.
_SEVERITY_LADDER: tuple[str, ...] = (
    "critical", "high", "medium", "low", "informational",
)

#: Off-ladder labels a lane may legitimately record: they are NOT tiers, and
#: promoting them onto the ladder would be worse than leaving them visible.
#: Re-exported from the one declaration so the write-side gate and `validate`'s
#: read-side one cannot drift again. (#3610)
_OFF_LADDER: frozenset[str] = OFF_LADDER_LABELS


def _validated_severity(severity: str | None) -> str | None:
    """*severity* folded to its canonical spelling. Raises on a typo. (#3523)

    The recorders are the SINGLE write path for a finding, so normalising here
    eliminates the whole class at one site for every current and future lane
    agent. Eight lane specialists write through them, each making an independent
    choice about capitalisation, and `Info` vs `Informational` is a genuine
    ambiguity -- both are natural and nothing at the write path said which is
    canonical. One engagement produced 30 `validate` warnings that way, from
    `Critical`/`High`/`Medium`/`Low`/`Info`/`Informational` in mixed case.

    The alternative -- telling each of the ten lane agents the exact casing --
    is the arrangement that produced the 30 warnings, and it regresses the
    moment a new lane is added.

    Raising on an unmatched value is as load-bearing as the folding: silent
    acceptance is why this reached `validate` at all, thirty findings later.
    """
    if severity is None:
        return None
    label = canonical_severity(severity)
    if not label or label in _SEVERITY_LADDER or label in _OFF_LADDER:
        return label
    raise ValueError(
        f"severity {severity!r} is not on the ladder. Accepted: "
        + ", ".join(_SEVERITY_LADDER)
        + " (aliases are folded: " + ", ".join(sorted(SEVERITY_ALIASES)) + ")"
        + ", or an off-ladder label: " + ", ".join(sorted(_OFF_LADDER))
    )


def add_finding(
    output_dir: Path,
    *,
    lane_shard: str = "",
    **kwargs: object,
) -> ManualFindings:
    """Record a finding: to the shared artefact, or to this lane's own shard.

    The shard branch exists because ``artifact_lock`` is per-host: see
    :func:`shard_route`. It is checked before the lock is taken, since the whole
    point is that on a distributed store the lock proves nothing.
    """
    lane = shard_route(Path(output_dir), lane_shard)
    from audit_core.phases.p4_manual_review.finding_shards import (
        KIND_FINDING,
        record,
        record_to_shard,
        shard_path,
    )

    if not lane:
        record(Path(output_dir), str(kwargs.get("lane") or ""), KIND_FINDING, kwargs)
        path = Path(output_dir) / "findings.json"
        raw = _load(path)
        return ManualFindings(
            findings=_rows_to_models(_load_rows(raw, "findings", path), Finding), notes=raw.get("notes", ""))

    record_to_shard(Path(output_dir), lane, KIND_FINDING, kwargs)
    rows = _shard_rows(Path(output_dir), lane, KIND_FINDING)
    return ManualFindings(
        findings=_rows_to_models(rows, Finding),
        notes=_shard_note(lane, shard_path(Path(output_dir), lane)),
    )


@_under_artifact_lock("findings.json")
def _add_finding_locked(
    output_dir: Path,
    *,
    lane: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    title: str | None = None,
    file: str | None = None,
    line: int | None = None,
    description: str | None = None,
    riskCluster: str | None = None,
    attackObjective: int | None = None,
    hypothesis: str | None = None,
    needsPoc: bool | None = None,
    needsFuzz: bool | None = None,
    needsFormal: bool | None = None,
    finding_id: str = "",
) -> ManualFindings:
    """Append a finding to ``findings.json`` and return the full collection.

    Every optional field defaults to ``None`` meaning *not supplied*: on a
    re-touch of an existing finding only the supplied fields are overlaid, so a
    partial re-add no longer resets the rest. (#2351)
    """
    path = output_dir / "findings.json"
    raw = _load(path)
    existing = _load_rows(raw, "findings", path)
    floor = _seq_floor(raw, "nextFindingSeq")

    # Idempotency: an explicit finding_id, or — only when no id was given — the
    # same (file, line, title) site, updates the existing record in place instead
    # of appending a duplicate.
    idx = _match_index(existing, ("id",), (finding_id,)) if finding_id else None
    # An explicit finding_id *is* the identity, so an id that matches nothing means
    # "record this as a new finding under that id" and must not fall through to the
    # site match. It used to: the site match found a pre-existing finding at the
    # same (file, line, title) and `fid` preferred the caller's id, overlaying it
    # onto that row — silently renaming the prior finding and orphaning every
    # exploit-candidates.json `findingId` / p7 / p8 reference keyed to the old id.
    # (#2430 / #2432)
    # The site match is also skipped when its key is degenerate — two findings with
    # no location/title both key to ("", 0, "") and the second would otherwise
    # silently overwrite the first. (#1923)
    if not finding_id and idx is None and (file or line or title):
        idx = _match_index(
            existing, ("file", "line", "title"), (file or "", line or 0, title or ""),
        )
    fid = (
        finding_id
        or (existing[idx].get("id") if idx is not None and isinstance(existing[idx], dict) else "")
        or _next_id("F-", existing, floor)
    )
    supplied = {
        "lane": lane,
        # A brand-new finding defaults to "open"; a re-touch that does not
        # mention status leaves the stored value alone. (#2351)
        "status": status if status is not None else ("open" if idx is None else None),
        # Folded to one spelling per tier ON WRITE, which is the only place it
        # can be fixed once. 83 findings reached p7 in nine spellings of five
        # tiers (`Low`/`low`, `Informational`/`informational`/`info`), `validate`
        # certified every one of them, and p7's ladder then rejected `info`
        # outright -- so four findings graded at the lowest VALID tier were
        # handled like the non-payable `qa`/`invalid` labels. (#3450)
        "severity": _validated_severity(severity),
        "title": title,
        "file": file,
        "line": line,
        "description": description,
        "riskCluster": riskCluster,
        "attackObjective": attackObjective,
        "hypothesis": hypothesis,
        "needsPoc": needsPoc,
        "needsFuzz": needsFuzz,
        "needsFormal": needsFormal,
    }

    # Key-preserving upsert: overlay onto the raw dict so unknown keys survive.
    rows = _upsert_raw(
        existing, _overlay(Finding, supplied, fid=fid, is_new=idx is None), idx,
    )
    if idx is None:
        # The p4 "first surfaced" edge of the #1292 traceability trail. No
        # producer ever wrote a lineage event, so `lineage_anomalies` could never
        # fire and `finding_journey` had nothing to narrate — a finding dropped
        # between p4 and p6 was indistinguishable from one that was never
        # promoted. Only a *newly created* row records `detected`; a re-touch of
        # an existing finding is not a new detection. (#2374)
        lineage.append_event(
            rows[-1], "p4_manual_review", "detected",
            to_state=str(rows[-1].get("status") or ""),
        )
    _save(path, {
        **raw,
        "findings": rows,
        "notes": raw.get("notes", ""),
        # Monotonic id high-water mark, so a hand-deleted finding's id is retired
        # rather than reissued to a different bug. (#2428)
        "nextFindingSeq": _bump_seq_floor("F-", rows, floor),
    })
    return ManualFindings(
        findings=_rows_to_models(rows, Finding), notes=raw.get("notes", ""),
    )


@_under_artifact_lock("findings.json")
def record_pack_findings(output_dir: Path, pack: str, rows: list[dict]) -> int:
    """Record bridged pack hits as open p4 findings, in one write.

    Keyed on the pack finding id, so a re-run updates in place, and a review
    decision already on the record (``status``, ``severity``) is kept: the bridge
    knows what a detector said, not what the reviewer concluded. (AUDIT-201)
    """
    path = output_dir / "findings.json"
    raw = _load(path)
    existing = _load_rows(raw, "findings", path)
    for row in rows:
        fid = str(row["id"])
        idx = _match_index(existing, ("id",), (fid,))
        fields = {
            "title": row.get("title", ""), "file": row.get("file", ""),
            "line": _int_or_zero(row.get("line")),
            "description": row.get("message", ""),
            "lane": f"pack:{pack}", "pack": pack, "detector": row.get("detector", ""),
        }
        if idx is None:
            known = {k: v for k, v in fields.items() if k in Finding.__dataclass_fields__}
            fields = {
                **_overlay(Finding, known, fid=fid, is_new=True), **fields,
                "status": "open", "needsPoc": True,
                "severity": _validated_severity(str(row.get("severity") or "")) or "",
            }
        existing = _upsert_raw(existing, fields, idx)
        if idx is None:
            lineage.append_event(
                existing[-1], "p4_manual_review", "detected", to_state="open")
    _save(path, {**raw, "findings": existing, "notes": raw.get("notes", "")})
    return len(rows)


def _int_or_zero(value: object) -> int:
    try:
        return int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return 0


def add_suspicious_site(
    output_dir: Path, *, lane_shard: str = "", **kwargs: object,
) -> SuspiciousSites:
    """Record a suspicious site: shared artefact, or this lane's own shard."""
    lane = shard_route(Path(output_dir), lane_shard)
    from audit_core.phases.p4_manual_review.finding_shards import (
        KIND_SITE,
        record,
        record_to_shard,
    )

    if not lane:
        record(Path(output_dir), str(kwargs.get("lane") or ""), KIND_SITE, kwargs)
        path = Path(output_dir) / "suspicious-sites.json"
        raw = _load(path)
        return SuspiciousSites(
            sites=_rows_to_models(_load_rows(raw, "sites", path), SuspiciousSite))

    record_to_shard(Path(output_dir), lane, KIND_SITE, kwargs)
    return SuspiciousSites(sites=_rows_to_models(
        _shard_rows(Path(output_dir), lane, KIND_SITE), SuspiciousSite))


@_under_artifact_lock("suspicious-sites.json")
def _add_suspicious_site_locked(
    output_dir: Path,
    *,
    file: str | None = None,
    function: str | None = None,
    reason: str | None = None,
    lane: str | None = None,
    severity: str | None = None,
    hypothesis: str | None = None,
    riskCluster: str | None = None,
) -> SuspiciousSites:
    """Append a suspicious site to ``suspicious-sites.json``.

    Optional fields default to ``None`` = *not supplied*, so a re-touch overlays
    only what the caller passed. (#2351)
    """
    path = output_dir / "suspicious-sites.json"
    raw = _load(path)
    existing = _load_rows(raw, "sites", path)

    supplied = {
        "file": file, "function": function, "reason": reason, "lane": lane,
        "severity": _validated_severity(severity),
        "hypothesis": hypothesis, "riskCluster": riskCluster,
    }

    # Idempotency: the same (file, function, reason) site updates in place. (#1084)
    idx = _match_index(
        existing, ("file", "function", "reason"),
        (file or "", function or "", reason or ""),
    )
    rows = _upsert_raw(
        existing,
        _overlay(SuspiciousSite, supplied, fid="", is_new=idx is None),
        idx,
    )
    _save(path, {**raw, "sites": rows})
    return SuspiciousSites(sites=_rows_to_models(rows, SuspiciousSite))


def _record_promotion_on_finding(output_dir: Path, finding_id: str) -> None:
    """Back-annotate the promoted finding's own lineage trail in ``findings.json``.

    Both lenses over the #1292 trail — the QA lens
    (:func:`~audit_core.lineage.lineage_anomalies`) and the report's
    :func:`~audit_core.lineage.finding_journey` — read it off the *finding* row, so
    recording the p4→p6 edge only on the candidate would leave both blind. The
    trail rides along as an unknown key, which :func:`_upsert_raw` already
    preserves across later re-touches.

    Best-effort by design: the promotion's own artifact is the source of truth for
    the candidate, so an absent / unreadable / corrupt findings.json degrades to
    "no back-annotation" rather than failing the promotion (:func:`_load` still
    backs the corrupt bytes up on its way out). (#2374)
    """
    if not finding_id:
        return
    path = output_dir / "findings.json"
    # Its own read-modify-write, so its own lock — a concurrent lane's
    # ``add_finding`` must not be clobbered by this back-annotation. (#3300)
    with artifact_lock(path):
        try:
            raw = _load(path)
            existing = _load_rows(raw, "findings", path)
        except (OSError, ValueError):
            return
        idx = _match_index(existing, ("id",), (finding_id,))
        if idx is None:
            return
        rows = list(existing)
        rows[idx] = lineage.append_event(
            dict(rows[idx]), "p4_manual_review", "promoted",
            to_state="exploit-candidate",
        )
        _save(path, {**raw, "findings": rows, "notes": raw.get("notes", "")})


def promote_to_exploit_candidate(
    output_dir: Path, *, lane_shard: str = "", **kwargs: object,
) -> ReviewExploitCandidates:
    """Promote a finding: shared artefact, or this lane's own shard.

    In a shard, ``findingId`` may be the *shard-local* key of a finding the same
    lane recorded (``L-002``): the global id does not exist until the merge
    allocates it, so promoting by a guessed ``F-00N`` would point the candidate
    at whatever bug happened to land on that number.
    """
    lane = shard_route(Path(output_dir), lane_shard)
    from audit_core.phases.p4_manual_review.finding_shards import (
        KIND_CANDIDATE,
        record,
        record_to_shard,
    )

    if not lane:
        record(Path(output_dir), str(kwargs.get("lane") or ""), KIND_CANDIDATE, kwargs)
        path = Path(output_dir) / "exploit-candidates.json"
        raw = _load(path)
        return ReviewExploitCandidates(
            candidates=_rows_to_models(_load_rows(raw, "candidates", path), ReviewExploitCandidate))

    record_to_shard(Path(output_dir), lane, KIND_CANDIDATE, kwargs)
    return ReviewExploitCandidates(candidates=_rows_to_models(
        _shard_rows(Path(output_dir), lane, KIND_CANDIDATE), ReviewExploitCandidate))


@_under_artifact_lock("exploit-candidates.json")
def _promote_to_exploit_candidate_locked(
    output_dir: Path,
    *,
    findingId: str = "",
    lane: str | None = None,
    title: str | None = None,
    severity: str | None = None,
    attackPath: str | None = None,
    readyForPoc: bool | None = None,
    pocPath: str | None = None,
    trustedAdmin: bool | None = None,
    nonExploit: dict | None = None,
    bugCondition: dict | None = None,
) -> ReviewExploitCandidates:
    """Append an exploit candidate to ``exploit-candidates.json``.

    Optional fields default to ``None`` = *not supplied*. (#2351)
    """
    path = output_dir / "exploit-candidates.json"
    raw = _load(path)
    existing = _load_rows(raw, "candidates", path)

    supplied = {
        "findingId": findingId, "lane": lane, "title": title,
        "severity": _validated_severity(severity),
        "attackPath": attackPath, "readyForPoc": readyForPoc,
        # The one route by which a PoC the framework did not generate can be
        # bound to a finding. (#3608)
        "pocPath": pocPath,
        "trustedAdmin": trustedAdmin,
        "nonExploit": nonExploit,
        "bugCondition": bugCondition,
    }
    if bugCondition:
        from audit_core.symbolic_poc import condition_error

        if problem := condition_error(bugCondition):
            raise ValueError(f"bugCondition: {problem}")
    if nonExploit:
        # Refused here, where the author can fix it, and not two phases later.
        from audit_core.validation_gate import carve_out_error

        problem = carve_out_error(nonExploit, severity=severity or "")
        if problem:
            raise ValueError(f"nonExploit: {problem}")

    # Idempotency: never promote the same findingId twice — update in place.
    # (An empty findingId can't be deduped, so it always appends.) (#1084)
    idx = _match_index(existing, ("findingId",), (findingId,)) if findingId else None
    overlay = _overlay(
        ReviewExploitCandidate, supplied, fid="", is_new=idx is None,
    )
    overlay.pop("id", None)  # ReviewExploitCandidate keys on findingId
    rows = _upsert_raw(existing, overlay, idx)
    if idx is None:
        # The literal p4→p6 promotion edge of the #1292 trail, which no producer
        # ever recorded. Written once, on the first promotion — a retry updates in
        # place and must not append a duplicate event. (#2374)
        lineage.append_event(
            rows[-1], "p4_manual_review", "promoted", to_state="exploit-candidate",
        )
        _record_promotion_on_finding(output_dir, findingId)
    _save(path, {**raw, "candidates": rows})
    return ReviewExploitCandidates(
        candidates=_rows_to_models(rows, ReviewExploitCandidate),
    )


def add_untested_invariant(
    output_dir: Path, *, lane_shard: str = "", **kwargs: object,
) -> UntestedInvariants:
    """Record an untested invariant: shared artefact, or this lane's own shard."""
    lane = shard_route(Path(output_dir), lane_shard)
    from audit_core.phases.p4_manual_review.finding_shards import (
        KIND_INVARIANT,
        record,
        record_to_shard,
    )

    if not lane:
        record(Path(output_dir), str(kwargs.get("lane") or ""), KIND_INVARIANT, kwargs)
        path = Path(output_dir) / "untested-invariants.json"
        raw = _load(path)
        return UntestedInvariants(
            invariants=_rows_to_models(_load_rows(raw, "invariants", path), UntestedInvariant))

    record_to_shard(Path(output_dir), lane, KIND_INVARIANT, kwargs)
    return UntestedInvariants(invariants=_rows_to_models(
        _shard_rows(Path(output_dir), lane, KIND_INVARIANT), UntestedInvariant))


@_under_artifact_lock("untested-invariants.json")
def _add_untested_invariant_locked(
    output_dir: Path,
    *,
    description: str | None = None,
    category: str | None = None,
    source: str | None = None,
    invariant_id: str = "",
    expression: str | None = None,
    expression_lang: str | None = None,
    notes: str | None = None,
) -> UntestedInvariants:
    """Append an untested invariant to ``untested-invariants.json``.

    Optional fields default to ``None`` = *not supplied*. (#2351)

    *expression* is the machine-checkable Solidity form. Recording one here is
    what lets Phase 5 assert the property rather than list it: a lane that
    understood a bug well enough to state its invariant had no channel to hand
    it over in executable form, so 20 of 20 reached ``invariant_suite`` as prose
    and were skipped. It stays OPTIONAL — a property that genuinely cannot be
    stated in code is recorded with *notes* saying why, which is an honest
    untested, not a silent one. (#3705)
    """
    path = output_dir / "untested-invariants.json"
    raw = _load(path)
    existing = _load_rows(raw, "invariants", path)
    floor = _seq_floor(raw, "nextInvariantSeq")

    # Idempotency: an explicit invariant_id, or — only when no id was given — the
    # same (description, category), updates in place instead of appending a
    # duplicate. (#1084) An explicit id that matches nothing names a *new* record;
    # falling through to the (description, category) match overlaid the caller's id
    # onto a pre-existing invariant and silently renamed it, the same defect as in
    # `add_finding`. (#2430 / #2432)
    idx = _match_index(existing, ("id",), (invariant_id,)) if invariant_id else None
    if not invariant_id and idx is None and (description or category):
        idx = _match_index(
            existing, ("description", "category"),
            (description or "", category or ""),
        )
    iid = (
        invariant_id
        or (existing[idx].get("id") if idx is not None and isinstance(existing[idx], dict) else "")
        or _next_id("UI-", existing, floor)
    )
    supplied = {
        "description": description, "category": category, "source": source,
        "expression": expression, "expressionLang": expression_lang,
        "notes": notes,
    }
    rows = _upsert_raw(
        existing,
        _overlay(UntestedInvariant, supplied, fid=iid, is_new=idx is None),
        idx,
    )
    _save(path, {
        **raw,
        "invariants": rows,
        # Same monotonic id high-water mark as findings.json. (#2428)
        "nextInvariantSeq": _bump_seq_floor("UI-", rows, floor),
    })
    return UntestedInvariants(invariants=_rows_to_models(rows, UntestedInvariant))
