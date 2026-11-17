"""Phase 4C — per-lane shards + a single-writer merge for the p4 recorders.

#3300 closed the lost-update window for the four Phase-4 recorders with an
advisory ``flock``.  That is correct for parallel lanes **on one host** and
nothing more.  ``flock`` is a per-host kernel primitive, so lanes running in
separate containers against a network-backed artifact store are not serialised
by it at all — and such volumes are typically not coherent across concurrently
running containers either.  The recorders are read-modify-write appends, so
under distributed fan-out they would silently drop findings: valid JSON, no
error, fewer findings, in the exact phase that produces them.  The Connext run
already paid that price once, working around it by forbidding the lanes to
record and transcribing 17 findings by hand. (#3330)

The fix is to stop treating the artifact file as the concurrency primitive.

**No two writers ever touch one path.**  A lane records into its *own* shard,
``p4_manual_review/lane-shards/<lane>.<writer>.json``, where ``<writer>`` is this
process's host+pid.  Two containers cannot collide on that name, so the shard
write needs no cross-host agreement of any kind — which is exactly why it works
where a lock cannot.

**Id allocation happens once.**  A shard carries no ``F-00N``: a lane cannot
know what the global sequence will be, and two lanes guessing is how ids
collide.  Records carry a shard-local key instead, and
:func:`merge_lane_shards` — the single writer, after the fan-out joins — replays
them through the ordinary recorders in :mod:`.manual_findings`, which allocate
ids under the existing ``artifact_lock``.  A promotion referring to a
shard-local finding key is rewritten to the id that finding actually got.

Single-host behaviour is unchanged: nothing shards unless a caller asks for it,
or unless the store itself reports that it cannot serialise writers — in which
case sharding is strictly better than the silent lost update it replaces, and
better than refusing to record the auditor's finding.
"""

from __future__ import annotations

import json
import os
import re
import socket
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.filelock import artifact_lock
from audit_core.models import LaneShardMerge, LaneShardSummary

PHASE = "4C"

#: The four record kinds, in the order the merge must replay them.  Findings
#: come first because a promotion can reference one by its shard-local key, and
#: that key can only be resolved to a real id after the finding has been
#: recorded and allocated one.
KIND_FINDING = "finding"
KIND_SITE = "site"
KIND_CANDIDATE = "candidate"
KIND_INVARIANT = "invariant"
KINDS: tuple[str, ...] = (KIND_FINDING, KIND_SITE, KIND_CANDIDATE, KIND_INVARIANT)

#: Where the shards live, relative to the p4 output dir.  A subdirectory rather
#: than a sibling so the render/validate passes that glob ``*.json`` over the
#: phase dir do not read a half-merged shard as a phase artefact.
SHARD_DIRNAME = "lane-shards"

#: Prefix of a shard-local record key.  Deliberately not ``F-``/``S-``/``UI-``:
#: a shard-local key must never be mistakable for an allocated id.
LOCAL_PREFIX = "L-"

_SLUG_RE = re.compile(r"[^a-z0-9]+")


# ── pure core ───────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class ShardRecord:
    """One record a lane wants recorded, exactly as the lane supplied it.

    ``fields`` holds only what the lane actually passed.  The recorders treat a
    missing key as "not supplied" and an explicit ``None`` as the same thing, so
    dropping the ``None``s here keeps a shard from silently resetting a field on
    a re-touch during the merge (the #2351 contract).
    """

    kind: str
    localId: str
    fields: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class LaneShard:
    """Everything one writer recorded for one lane."""

    lane: str
    writer: str
    records: tuple[ShardRecord, ...] = ()
    path: str = ""


def slugify(text: str) -> str:
    """Filename-safe form of a lane name (``"Access Control"`` -> ``access-control``)."""
    slug = _SLUG_RE.sub("-", (text or "").strip().lower()).strip("-")
    return slug or "unnamed-lane"


def shard_filename(lane: str, writer: str) -> str:
    """The one path this ``(lane, writer)`` pair owns.

    The writer token is in the name on purpose.  Keying by lane alone would let
    two containers retrying the same lane overwrite each other whole, which is
    the lost update again with a bigger blast radius.
    """
    return f"{slugify(lane)}.{slugify(writer)}.json"


def clean_fields(fields: Mapping[str, object]) -> dict:
    """Drop the ``None``s: ``None`` means "not supplied", and so does absence."""
    return {k: v for k, v in fields.items() if v is not None}


def next_local_id(existing: Sequence[ShardRecord]) -> str:
    """The next shard-local key.  Scoped to one shard, so no coordination.

    One past the highest key present, not ``len + 1``: a merge now rewrites a
    shard down to its failed records, so a shard can hold ``L-003`` alone, and
    counting would mint a second ``L-002`` beside a promotion that may already
    name the first.
    """
    highest = len(existing)
    for r in existing:
        suffix = r.localId[len(LOCAL_PREFIX):] if r.localId.startswith(LOCAL_PREFIX) else ""
        if suffix.isdigit():
            highest = max(highest, int(suffix))
    return f"{LOCAL_PREFIX}{highest + 1:03d}"


def shard_to_dict(shard: LaneShard) -> dict:
    return {
        "lane": shard.lane,
        "writer": shard.writer,
        "records": [
            {"kind": r.kind, "localId": r.localId, "fields": dict(r.fields)}
            for r in shard.records
        ],
    }


def parse_shard(raw: object, *, path: str = "") -> LaneShard | None:
    """Pure core: a shard file's parsed JSON in, a :class:`LaneShard` out.

    Anything malformed yields ``None`` rather than raising.  A shard is written
    by another process, possibly on another machine, possibly mid-crash; taking
    the whole merge down because one shard is truncated would lose every *other*
    lane's findings, which is the failure this module exists to prevent.  The
    merge reports the unreadable shard instead.
    """
    if not isinstance(raw, dict):
        return None
    lane = raw.get("lane")
    writer = raw.get("writer")
    rows = raw.get("records")
    if not isinstance(lane, str) or not isinstance(writer, str):
        return None
    if not isinstance(rows, list):
        return None
    records: list[ShardRecord] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        kind = row.get("kind")
        if kind not in KINDS:
            continue
        fields = row.get("fields")
        local = row.get("localId")
        records.append(ShardRecord(
            kind=kind,
            localId=local if isinstance(local, str) else "",
            fields=clean_fields(fields) if isinstance(fields, dict) else {},
        ))
    return LaneShard(lane=lane, writer=writer, records=tuple(records), path=path)


def merge_order(shards: Iterable[LaneShard]) -> list[LaneShard]:
    """Shards in a deterministic replay order.

    The merge allocates every id, so the order it replays in *is* the id
    assignment.  Sorting by ``(lane, writer)`` makes two merges over the same
    shard set produce the same ids, which is what lets the acceptance test
    ("N lanes produce N findings, repeatably") mean anything.
    """
    return sorted(shards, key=lambda s: (s.lane, s.writer))


def resolve_finding_ref(value: object, local_to_id: Mapping[str, str]) -> str:
    """Rewrite a promotion's ``findingId`` from a shard-local key to the real id.

    A lane cannot know the global id, so it promotes by the shard-local key of
    the finding it recorded moments earlier.  A value that is not a known local
    key passes through untouched: it is either a real id from a previous merge
    or a caller mistake, and silently blanking it would orphan the candidate.
    """
    if not isinstance(value, str) or not value:
        return ""
    return local_to_id.get(value, value)


# ── shell ───────────────────────────────────────────────────────────────────


def writer_id() -> str:
    """A token unique to this process on this machine.

    Host plus pid: two containers have different hostnames, two processes on one
    host have different pids, so no two writers share a shard path.
    """
    override = os.environ.get("AUDIT_CORE_P4_WRITER")
    if override:
        return override
    try:
        host = socket.gethostname() or "host"
    except OSError:  # pragma: no cover - gethostname practically never fails
        host = "host"
    return f"{host}-{os.getpid()}"


def shard_dir(output_dir: Path) -> Path:
    return Path(output_dir) / SHARD_DIRNAME


def shard_path(output_dir: Path, lane: str, writer: str = "") -> Path:
    return shard_dir(output_dir) / shard_filename(lane, writer or writer_id())


def read_shard(path: Path) -> LaneShard | None:
    """Load one shard file, or ``None`` when it is absent or malformed."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return None
    return parse_shard(raw, path=str(path))


def _write_shard(path: Path, shard: LaneShard) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        tmp.write_text(json.dumps(shard_to_dict(shard), indent=2) + "\n",
                       encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            tmp.unlink()
        except OSError:
            pass


def record_to_shard(
    output_dir: Path,
    shard_lane: str,
    kind: str,
    fields: Mapping[str, object] | None = None,
    *,
    writer: str = "",
) -> LaneShard:
    """Append one record to this writer's shard for *shard_lane*.

    The payload is an explicit ``fields`` mapping rather than ``**kwargs``: a
    finding carries its own ``lane`` field, and a ``**kwargs`` signature would
    have the record's ``lane`` collide with the shard's, so a lane recording the
    lane it belongs to would fail on its first call.

    No cross-writer coordination happens or is needed: this path belongs to this
    ``(shard_lane, writer)`` pair alone.  The ``artifact_lock`` taken here is
    only for threads *inside* this process appending to the same shard, which
    one host can always serialise.
    """
    if kind not in KINDS:
        raise ValueError(f"unknown shard record kind {kind!r}; expected one of {KINDS}")
    path = shard_path(Path(output_dir), shard_lane, writer)
    with artifact_lock(path):
        shard = read_shard(path) or LaneShard(
            lane=shard_lane, writer=writer or writer_id(), path=str(path))
        record = ShardRecord(
            kind=kind, localId=next_local_id(shard.records),
            fields=clean_fields(fields or {}),
        )
        merged = LaneShard(
            lane=shard.lane, writer=shard.writer,
            records=(*shard.records, record), path=str(path),
        )
        _write_shard(path, merged)
    return merged


def read_shards(output_dir: Path) -> tuple[list[LaneShard], list[str]]:
    """Every readable shard, plus the paths of the ones that were not."""
    directory = shard_dir(Path(output_dir))
    if not directory.is_dir():
        return [], []
    shards: list[LaneShard] = []
    unreadable: list[str] = []
    for path in sorted(directory.glob("*.json")):
        shard = read_shard(path)
        if shard is None:
            unreadable.append(str(path))
        else:
            shards.append(shard)
    return shards, unreadable


#: ``kind -> the *locked* recorder to replay it through``.
#:
#: The private ``_*_locked`` entry points, never the public wrappers: those
#: consult :func:`~audit_core.phases.p4_manual_review.manual_findings.shard_route`
#: and would route the record straight back into a shard on a store that cannot
#: serialise writers, so the merge would fold nothing forever.  The merge is the
#: single writer by construction, which is what makes taking the ordinary
#: artifact lock here correct.
_RECORDERS: dict[str, str] = {
    KIND_FINDING: "_add_finding_locked",
    KIND_SITE: "_add_suspicious_site_locked",
    KIND_CANDIDATE: "_promote_to_exploit_candidate_locked",
    KIND_INVARIANT: "_add_untested_invariant_locked",
}


def _as_line(value: object) -> int:
    """A shard field as a line number, tolerating whatever a lane put there.

    Shard fields are ``object``: they came off JSON another process wrote, so a
    ``line`` of ``"42"``, ``null`` or a dict all have to resolve to *something*
    rather than crash the merge and lose the other lanes' findings.
    """
    if isinstance(value, bool) or value is None:
        return 0
    try:
        return int(value)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return 0


def _allocated_id(kind: str, result: object, fields: Mapping[str, object]) -> str:
    """Which id the recorder just gave this record.

    Not "the last row": the recorders *upsert*, so a record matching an existing
    one updates in place and the row it landed on is wherever that record
    already sat.  Re-deriving the id from the same key the recorder matched on
    is the only way a promotion can point at the right finding.
    """
    if kind == KIND_FINDING:
        explicit = fields.get("finding_id")
        if isinstance(explicit, str) and explicit:
            return explicit
        want = (
            str(fields.get("file") or ""),
            _as_line(fields.get("line")),
            str(fields.get("title") or ""),
        )
        rows = getattr(result, "findings", None) or []
        for row in reversed(rows):
            key = (str(row.file or ""), int(row.line or 0), str(row.title or ""))
            if key == want:
                return str(row.id or "")
        return str(rows[-1].id or "") if rows else ""
    if kind == KIND_INVARIANT:
        explicit = fields.get("invariant_id")
        if isinstance(explicit, str) and explicit:
            return explicit
        want_inv = (
            str(fields.get("description") or ""),
            str(fields.get("category") or ""),
        )
        rows = getattr(result, "invariants", None) or []
        for row in reversed(rows):
            if (str(row.description or ""), str(row.category or "")) == want_inv:
                return str(row.id or "")
        return str(rows[-1].id or "") if rows else ""
    return ""


def _record_one(
    output_dir: Path, record: ShardRecord, local_to_id: Mapping[str, str],
) -> tuple[str, str]:
    """Replay one shard record through the real recorder.  Returns (id, error)."""
    from audit_core.phases.p4_manual_review import manual_findings

    fn = getattr(manual_findings, _RECORDERS[record.kind])
    kwargs = dict(record.fields)
    if record.kind == KIND_CANDIDATE:
        kwargs["findingId"] = resolve_finding_ref(
            kwargs.get("findingId"), local_to_id)
    try:
        result = fn(output_dir, **kwargs)
    except (OSError, ValueError, TypeError) as exc:
        # One bad record must not cost the other lanes their findings, which is
        # the whole reason this merge exists. Report it and keep going.
        return "", f"{type(exc).__name__}: {exc}"
    return _allocated_id(record.kind, result, kwargs), ""


def _retained(record: ShardRecord, local_to_id: Mapping[str, str]) -> ShardRecord:
    """A failed *record* as it is kept for the next merge.

    A promotion's ``findingId`` is rewritten to the real id when this merge
    already allocated it: the shard-local key only means something inside the
    shard that minted it, and the finding it named has left that shard.
    """
    if record.kind != KIND_CANDIDATE:
        return record
    fields = dict(record.fields)
    ref = resolve_finding_ref(fields.get("findingId"), local_to_id)
    if ref:
        fields["findingId"] = ref
    return ShardRecord(kind=record.kind, localId=record.localId, fields=fields)


def merge_lane_shards(
    output_dir: Path, *, clear: bool = True,
) -> LaneShardMerge:
    """The single writer: fold every lane shard into the shared artefacts.

    Called once, after the fan-out joins.  Every shard is replayed through the
    ordinary recorders, so their idempotency (a re-run of one lane updates in
    place rather than duplicating), their ``lineage`` events and their monotonic
    id high-water marks all apply unchanged — this adds a safe way to *reach*
    them from many writers, it does not replace them.

    *clear* removes a merged shard so a second merge is a no-op rather than a
    double-record.  The recorders' own idempotency means a replay would update
    in place rather than duplicate, but only where the record carries a
    dedupable key, so not relying on that is cheaper than explaining when it
    holds.
    """
    from audit_core.runner import log

    out = Path(output_dir)
    shards, unreadable = read_shards(out)
    ordered = merge_order(shards)

    counts = dict.fromkeys(KINDS, 0)
    errors: list[str] = []
    summaries: list[LaneShardSummary] = []
    #: Per shard path, the records that did NOT replay. Kept so ``clear`` can
    #: leave exactly those on disk.
    failed_by_path: dict[str, list[ShardRecord]] = {}

    for shard in ordered:
        # Shard-scoped, deliberately rebuilt per shard: every shard numbers its
        # records from L-001, so carrying the map across shards would resolve
        # one lane's promotion to another lane's finding.
        local_to_id: dict[str, str] = {}
        # Findings first within each shard, so a promotion in the same shard can
        # resolve the shard-local key of the finding it refers to.
        by_kind = {k: [r for r in shard.records if r.kind == k] for k in KINDS}
        shard_counts = dict.fromkeys(KINDS, 0)
        for kind in KINDS:
            for record in by_kind[kind]:
                allocated, error = _record_one(out, record, local_to_id)
                if error:
                    errors.append(f"{shard.lane}/{shard.writer} {record.localId}: {error}")
                    failed_by_path.setdefault(shard.path, []).append(
                        _retained(record, local_to_id))
                    continue
                if allocated and record.localId:
                    local_to_id[record.localId] = allocated
                counts[kind] += 1
                shard_counts[kind] += 1
        summaries.append(LaneShardSummary(
            lane=shard.lane, writer=shard.writer, path=shard.path,
            findings=shard_counts[KIND_FINDING],
            sites=shard_counts[KIND_SITE],
            candidates=shard_counts[KIND_CANDIDATE],
            invariants=shard_counts[KIND_INVARIANT],
        ))

    if clear:
        # Only what replayed is removed. This used to unlink every shard it had
        # read, including one whose records had just failed to replay, so a
        # record rejected here (a severity off the ladder, say) was reported
        # once in `errors` and then deleted with its shard: the next merge saw
        # `no-shards` and the lane's finding was gone with nothing left to fix
        # and re-merge. A shard that replayed in full is unlinked; one that did
        # not is rewritten to hold only its failed records, so a re-merge after
        # the fix retries those and does not double-record the rest.
        for shard in ordered:
            failed = failed_by_path.get(shard.path)
            try:
                if failed:
                    _write_shard(Path(shard.path), LaneShard(
                        lane=shard.lane, writer=shard.writer,
                        records=tuple(failed), path=shard.path,
                    ))
                else:
                    Path(shard.path).unlink()
            except OSError:
                pass

    total = sum(counts.values())
    status = "run" if (ordered or unreadable) else "no-shards"
    if status == "no-shards":
        notes = (
            "no lane shards to merge. That is the normal single-host case: the "
            "recorders write the shared artefacts directly under an "
            "artifact_lock, and only a caller that asked to shard (or a store "
            "that cannot serialise writers) produces shards for this to fold in."
        )
    else:
        notes = (
            f"merged {total} record(s) from {len(ordered)} lane shard(s) as the "
            f"single writer; every id was allocated here, once"
        )
        if unreadable:
            notes += (
                f". {len(unreadable)} shard(s) could not be read and were NOT "
                f"merged: their lanes' records are missing from this run"
            )
        if errors:
            notes += f". {len(errors)} record(s) failed to replay"
            if clear:
                notes += (
                    " and were kept in their lane shard for a re-merge once "
                    "fixed"
                )

    log(PHASE, notes)
    return LaneShardMerge(
        status=status,
        shards=summaries,
        merged=total,
        findings=counts[KIND_FINDING],
        sites=counts[KIND_SITE],
        candidates=counts[KIND_CANDIDATE],
        invariants=counts[KIND_INVARIANT],
        unreadableShards=unreadable,
        errors=errors,
        # "empty != clean": a merge that folded nothing because every shard was
        # unreadable must not look like a merge that folded nothing because
        # there was nothing to fold.
        degraded=bool(unreadable or errors),
        notes=notes,
    )
