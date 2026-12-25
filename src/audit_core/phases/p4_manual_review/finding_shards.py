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

**This is the only write path.** (AUDIT-207) A recorder call always appends to
its own shard first, so a record is durable before anything is shared. What
differs is who folds it in:

* a call with no ``lane_shard`` folds at once, through :func:`record`. Folding is
  claimed, not queued for: one writer holds the claim and folds *everything*
  pending, and the others find their record already folded when they look. The
  caller gets its real id back, as it always did;
* a call that names a ``lane_shard`` leaves its shard for
  :func:`merge_lane_shards`, because its lanes are on other hosts.

A shard belongs to its writer, so a merger never edits one. What has been folded
is kept in the merge index instead, keyed by record. That makes a second merge a
no-op whether or not the shards are still there, and lets a promotion name a
finding that was folded long ago.
"""

from __future__ import annotations

import json
import os
import re
import socket
import threading
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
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

#: Holds the merge index and the fold claim. Hidden, and one level down, so the
#: shard glob does not read either as a shard.
_STATE_DIRNAME = ".merge"

#: A fold touches its claim after every record, so one this old has no owner.
_CLAIM_STALE_S = 30.0
_CLAIM_POLL_S = 0.01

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
    """The next record key: a readable counter, and a token that makes it unique.

    The counter alone repeats in every shard, so a lane whose CLI calls are
    separate processes, and so separate shards, could not name its own finding.
    """
    return f"{LOCAL_PREFIX}{len(existing) + 1:03d}-{uuid.uuid4().hex[:8]}"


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


#: Containers can share a hostname, and every one of them starts at pid 1.
_PROCESS_TOKEN = uuid.uuid4().hex[:6]


def writer_id() -> str:
    """A token unique to this process: host, pid and a random part."""
    override = os.environ.get("AUDIT_CORE_P4_WRITER")
    if override:
        return override
    try:
        host = socket.gethostname() or "host"
    except OSError:  # pragma: no cover - gethostname practically never fails
        host = "host"
    return f"{host}-{os.getpid()}-{_PROCESS_TOKEN}"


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
    atomic_write_text(path, json.dumps(shard_to_dict(shard), indent=2) + "\n")


#: Process-local per-path locks serialising threads *within this process*
#: appending to or cleaning up the same shard file. Cross-process and cross-host
#: writers never share a shard path, so no OS/flock lock is taken. (AUDIT-207)
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.Lock] = {}


def _path_lock(path: Path) -> threading.Lock:
    resolved = path.resolve()
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(resolved)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[resolved] = lock
        return lock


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
    ``(shard_lane, writer)`` pair alone.  A lightweight in-process thread lock
    protects concurrent threads inside this process appending to the same shard;
    no OS/flock ``artifact_lock`` is taken. (AUDIT-207)
    """
    if kind not in KINDS:
        raise ValueError(f"unknown shard record kind {kind!r}; expected one of {KINDS}")
    path = shard_path(Path(output_dir), shard_lane, writer)
    with _path_lock(path):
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


#: ``kind -> the direct single-writer recorder to replay it through``.
#:
#: These private ``_*_direct`` entry points write directly to the shared
#: artefacts under the cross-host fold claim, never routing back into a shard
#: and taking no per-host ``artifact_lock``. (AUDIT-207)
_RECORDERS: dict[str, str] = {
    KIND_FINDING: "_add_finding_direct",
    KIND_SITE: "_add_suspicious_site_direct",
    KIND_CANDIDATE: "_promote_to_exploit_candidate_direct",
    KIND_INVARIANT: "_add_untested_invariant_direct",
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
    output_dir: Path, record: ShardRecord, finding_id: str,
) -> str:
    """Replay one shard record through the real recorder. Returns its id."""
    from audit_core.phases.p4_manual_review import manual_findings

    fn = getattr(manual_findings, _RECORDERS[record.kind])
    kwargs = dict(record.fields)
    if record.kind == KIND_CANDIDATE:
        kwargs["findingId"] = finding_id
    return _allocated_id(record.kind, fn(output_dir, **kwargs), kwargs)


# ── the fold ────────────────────────────────────────────────────────────────


def _state_dir(output_dir: Path) -> Path:
    return shard_dir(output_dir) / _STATE_DIRNAME


def _key(shard: LaneShard, record: ShardRecord) -> str:
    return f"{slugify(shard.lane)}/{slugify(shard.writer)}/{record.localId}"


def load_index(output_dir: Path) -> dict[str, dict]:
    """``{record key: {"id", "error"}}`` for every record already folded."""
    try:
        raw = json.loads((_state_dir(output_dir) / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in raw.items() if isinstance(v, dict)} if isinstance(raw, dict) else {}


def _local_ids(index: Mapping[str, dict], shard: LaneShard) -> dict[str, str]:
    """Local key → allocated id, as *shard* may use it.

    Its own records win. A key of another shard counts only when it is unique,
    which a shard written before keys carried a token cannot promise.
    """
    own = f"{slugify(shard.lane)}/{slugify(shard.writer)}/"
    seen: dict[str, set[str]] = {}
    out: dict[str, str] = {}
    for key, row in index.items():
        if row.get("id"):
            seen.setdefault(key.rsplit("/", 1)[-1], set()).add(str(row["id"]))
    out.update({k: next(iter(v)) for k, v in seen.items() if len(v) == 1})
    for key, row in index.items():
        if key.startswith(own) and row.get("id"):
            local = key[len(own):]
            # The counter alone is enough inside the shard that counted it.
            out[local] = out[local.rsplit("-", 1)[0] if local.count("-") > 1 else local] = (
                str(row["id"]))
    return out


def pending_records(output_dir: Path) -> int:
    """How many recorded findings, sites, … are not in the shared artefacts yet."""
    index = load_index(output_dir)
    shards, unreadable = read_shards(output_dir)
    return len(unreadable) + sum(
        1 for s in shards for r in s.records if _key(s, r) not in index)


class _Claim:
    """The right to fold. Exclusive file creation, so it holds across hosts."""

    def __init__(self, output_dir: Path) -> None:
        self.path = _state_dir(output_dir) / "claim"
        self.token = uuid.uuid4().hex

    def take(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            self._evict_if_dead()
            return False
        with os.fdopen(fd, "w") as fh:
            fh.write(self.token)
        return True

    def _evict_if_dead(self) -> None:
        try:
            if time.time() - self.path.stat().st_mtime < _CLAIM_STALE_S:
                return
            # Rename, so that of two writers evicting it only one succeeds.
            grave = self.path.with_name(f"claim-{self.token}")
            os.rename(self.path, grave)
            grave.unlink()
        except OSError:
            pass

    def touch(self) -> None:
        try:
            os.utime(self.path)
        except OSError:
            pass

    def release(self) -> None:
        try:
            if self.path.read_text() == self.token:
                self.path.unlink()
        except OSError:
            pass


_HELD_CLAIMS = threading.local()


def _held_set() -> set[Path]:
    held: set[Path] | None = getattr(_HELD_CLAIMS, "paths", None)
    if held is None:
        held = set()
        _HELD_CLAIMS.paths = held
    return held


@contextmanager
def _claimed(output_dir: Path) -> Iterator[_Claim | None]:
    """The claim, or ``None`` when another writer is folding right now."""
    resolved = Path(output_dir).resolve()
    held_set = _held_set()
    claim = _Claim(output_dir)
    if resolved in held_set:
        yield claim
        return
    held = claim.take()
    if held:
        held_set.add(resolved)
    try:
        yield claim if held else None
    finally:
        if held:
            held_set.discard(resolved)
            claim.release()


@contextmanager
def p4_write_claim(output_dir: Path) -> Iterator[_Claim]:
    """Acquire the cross-host exclusive write claim for *output_dir* (AUDIT-207).

    Uses atomic ``O_CREAT | O_EXCL`` claim files with stale-claim eviction
    instead of per-host ``flock`` (``artifact_lock``), so shared p4 artefact
    mutations are serialised across both local processes and separate containers.
    Re-entrant within the same thread.
    """
    out = Path(output_dir)
    resolved = out.resolve()
    held_set = _held_set()
    if resolved in held_set:
        yield _Claim(out)
        return
    deadline = time.monotonic() + 2 * _CLAIM_STALE_S
    while True:
        with _claimed(out) as claim:
            if claim is not None:
                yield claim
                return
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"timed out waiting for p4 write claim in {out}; another writer "
                f"held the claim throughout"
            )
        time.sleep(_CLAIM_POLL_S)


@dataclass(slots=True)
class _Fold:
    """What one pass over the pending shards did."""

    shards: list[LaneShard] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)
    counts: dict[str, dict[str, int]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    #: Keys left pending because the shared artefact itself is unusable.
    blocked: dict[str, Exception] = field(default_factory=dict)


def _fold(output_dir: Path, claim: _Claim) -> _Fold:
    """Replay every pending record. The caller holds *claim*."""
    from audit_core.phases.p4_manual_review.manual_findings import (
        UnreadableArtifactError,
    )

    index = load_index(output_dir)
    shards, unreadable = read_shards(output_dir)
    done = _Fold(shards=merge_order(shards), unreadable=unreadable)
    for shard in done.shards:
        counts = done.counts.setdefault(shard.path, dict.fromkeys(KINDS, 0))
        # Findings first, so a promotion can resolve the one it refers to.
        for record in sorted(shard.records, key=lambda r: KINDS.index(r.kind)):
            key = _key(shard, record)
            if key in index:
                continue
            ref = resolve_finding_ref(
                record.fields.get("findingId"), _local_ids(index, shard)
            ) if record.kind == KIND_CANDIDATE else ""
            error = ""
            allocated = ""
            try:
                allocated = _record_one(output_dir, record, ref)
            except (UnreadableArtifactError, OSError) as exc:
                # Nothing is wrong with the record. It stays pending, and is
                # folded once somebody has repaired the artefact.
                done.blocked[key] = exc
                done.errors.append(f"{shard.lane}/{shard.writer} {record.localId}: {exc}")
                continue
            except (ValueError, TypeError) as exc:
                # One bad record must not cost the other lanes their findings.
                error = str(exc)
                done.errors.append(
                    f"{shard.lane}/{shard.writer} {record.localId}: "
                    f"{type(exc).__name__}: {exc}")
            else:
                counts[record.kind] += 1
            index[key] = {"id": allocated, **({"error": error} if error else {})}
            # After each record, not at the end: a crash part-way must not
            # replay what is already in the shared artefact.
            atomic_write_text(_state_dir(output_dir) / "index.json",
                              json.dumps(index, indent=1) + "\n")
            claim.touch()
    return done


def _drop_folded(output_dir: Path, shards: Iterable[LaneShard]) -> None:
    """Delete the shards whose every record is folded."""
    index = load_index(output_dir)
    for shard in shards:
        path = Path(shard.path)
        with _path_lock(path):
            now = read_shard(path)
            if now and all(_key(now, r) in index for r in now.records):
                path.unlink(missing_ok=True)


def record(output_dir: Path, lane: str, kind: str, fields: Mapping[str, object]) -> str:
    """Record on the shared artefacts, and return the allocated id.

    Writes an immutable unique single-record shard file first (zero lock
    contention across threads, processes, or containers), then folds under the
    cross-host claim. When another writer holds the claim it is folding this
    record too, or is about to look again, so this waits for the answer and not
    for a turn. Raises ``ValueError`` when the recorder refused the record.
    """
    out = Path(output_dir)
    unique_writer = f"{writer_id()}-{uuid.uuid4().hex[:8]}"
    shard = record_to_shard(out, lane or "unfiled", kind, fields, writer=unique_writer)
    key = _key(shard, shard.records[-1])
    deadline = time.monotonic() + 2 * _CLAIM_STALE_S
    while True:
        with _claimed(out) as claim:
            if claim is not None:
                blocked = _fold(out, claim).blocked.get(key)
                if blocked is not None:
                    raise blocked
        row = load_index(out).get(key)
        if row is not None:
            break
        if time.monotonic() > deadline:
            raise TimeoutError(
                f"recorded to {shard.path}, but another writer has held the fold "
                f"claim throughout. The record is safe: run merge-lane-shards")
        time.sleep(_CLAIM_POLL_S)
    _drop_folded(out, [shard])
    if row.get("error"):
        raise ValueError(row["error"])
    return str(row.get("id") or "")


def merge_lane_shards(
    output_dir: Path, *, clear: bool = True,
) -> LaneShardMerge:
    """The single writer: fold every lane shard into the shared artefacts.

    Called once, after the fan-out joins. Every record is replayed through the
    ordinary recorders, so their idempotency, ``lineage`` events and id
    high-water marks all apply unchanged.

    *clear* removes a shard once every record in it is folded. A shard holding
    one that could not be is always kept: it is the only copy.
    """
    from audit_core.runner import log

    out = Path(output_dir)
    done = _Fold()
    if any(shard_dir(out).glob("*.json")):
        deadline = time.monotonic() + 2 * _CLAIM_STALE_S
        while True:
            with _claimed(out) as claim:
                if claim is not None:
                    done = _fold(out, claim)
                    break
            if time.monotonic() > deadline:
                raise TimeoutError("another writer has held the fold claim throughout")
            time.sleep(_CLAIM_POLL_S)
        if clear:
            _drop_folded(out, done.shards)

    summaries = [LaneShardSummary(
        lane=shard.lane, writer=shard.writer, path=shard.path,
        findings=c[KIND_FINDING], sites=c[KIND_SITE],
        candidates=c[KIND_CANDIDATE], invariants=c[KIND_INVARIANT],
    ) for shard in done.shards for c in [done.counts[shard.path]]]
    counts = {k: sum(c[k] for c in done.counts.values()) for k in KINDS}
    total = sum(counts.values())
    status = "run" if (done.shards or done.unreadable) else "no-shards"
    if status == "no-shards":
        notes = (
            "no lane shards to merge. That is the normal single-host case: a "
            "recorder call folds its own shard as it returns, and only a lane "
            "that named a lane_shard leaves one for this step."
        )
    else:
        notes = (
            f"merged {total} record(s) from {len(done.shards)} lane shard(s) as the "
            f"single writer; every id was allocated here, once"
        )
        if done.unreadable:
            notes += (
                f". {len(done.unreadable)} shard(s) could not be read and were NOT "
                f"merged: their lanes' records are missing from this run"
            )
        if done.errors:
            notes += f". {len(done.errors)} record(s) failed to replay"

    log(PHASE, notes)
    return LaneShardMerge(
        status=status,
        shards=summaries,
        merged=total,
        findings=counts[KIND_FINDING],
        sites=counts[KIND_SITE],
        candidates=counts[KIND_CANDIDATE],
        invariants=counts[KIND_INVARIANT],
        unreadableShards=done.unreadable,
        errors=done.errors,
        # "empty != clean": a merge that folded nothing because every shard was
        # unreadable must not look like a merge that folded nothing because
        # there was nothing to fold.
        degraded=bool(done.unreadable or done.errors),
        notes=notes,
    )
