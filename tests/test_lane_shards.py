"""Distributed p4 fan-out: per-lane shards + a single-writer merge. (#3330)

#3300 closed the lost-update window for the four Phase-4 recorders with an
advisory `flock`. That covers parallel lanes on ONE host and nothing else:
`flock` is a per-host kernel primitive, so lanes in separate containers against
a network-backed artifact store are not serialised by it at all, and the
recorders' read-modify-write appends would drop findings silently — valid JSON,
no error, fewer findings, in the exact phase that produces them.

These tests deliberately **do not depend on `flock` working**: every writer owns
a distinct path, so the guarantee holds on a store with no locking whatsoever.
That is the point, and it is why `test_finding_concurrency.py` (which skips when
locking is unavailable) cannot cover this case.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.filelock import SCOPE_ANY, SCOPE_HOST, StoreLocking, store_locking
from audit_core.phases.p4_manual_review.finding_shards import (
    KIND_CANDIDATE,
    KIND_FINDING,
    KIND_SITE,
    LaneShard,
    ShardRecord,
    clean_fields,
    merge_lane_shards,
    merge_order,
    parse_shard,
    pending_records,
    read_shards,
    record_to_shard,
    resolve_finding_ref,
    shard_dir,
    shard_filename,
    shard_path,
    slugify,
    writer_id,
)
from audit_core.phases.p4_manual_review.manual_findings import (
    add_finding,
    add_suspicious_site,
    add_untested_invariant,
    promote_to_exploit_candidate,
    shard_route,
)

_N_LANES = 12


# ── the successor to lock_supported() ───────────────────────────────────────


class TestStoreLocking:
    def test_cross_host_writers_are_never_serialised(self, tmp_path):
        # The whole defect in one assertion. `lock_supported()` answers "does
        # this interpreter have fcntl?", which is True on every Linux box —
        # including the ones fanning lanes out across containers, where the
        # answer a caller actually needs is "no".
        s = store_locking(tmp_path / "findings.json", writers=SCOPE_ANY)
        assert s.serialises is False
        assert s.scope == SCOPE_ANY
        assert "other hosts" in s.reason or "other containers" in s.reason

    def test_host_scoped_probe_reports_a_working_store(self, tmp_path):
        s = store_locking(tmp_path / "findings.json")
        assert s.scope == SCOPE_HOST
        if s.serialises:
            assert s.mechanism in ("flock", "msvcrt")
            assert s.reason == ""
        else:
            # A store that cannot serialise must SAY so, not answer True and
            # leave the caller to discover lost updates.
            assert s.reason

    def test_an_unopenable_lock_path_is_reported_not_assumed_fine(self, tmp_path):
        # A directory we cannot write a lock file into cannot serialise anything.
        target = tmp_path / "nope" / "findings.json"
        with patch("audit_core.filelock.os.open", side_effect=OSError("denied")):
            s = store_locking(target)
        assert s.serialises is False
        assert "lock file" in s.reason

    def test_a_filesystem_that_refuses_flock_is_reported(self, tmp_path):
        with patch("audit_core.filelock.fcntl.flock",
                   side_effect=OSError("no locks available")):
            s = store_locking(tmp_path / "findings.json")
        assert s.serialises is False
        assert "does not support flock" in s.reason

    def test_contention_counts_as_working_not_broken(self, tmp_path):
        # Another writer holding the lock is proof the mechanism works.
        # BlockingIOError subclasses OSError, so getting this backwards would
        # report a healthy store as unserialisable under load — precisely when
        # it matters.
        with patch("audit_core.filelock.fcntl.flock", side_effect=BlockingIOError()):
            s = store_locking(tmp_path / "findings.json")
        assert s.serialises is True
        assert s.mechanism == "flock"

    def test_no_locking_primitive_at_all_is_reported(self, tmp_path):
        with patch("audit_core.filelock.lock_supported", return_value=False):
            s = store_locking(tmp_path / "findings.json")
        assert s.serialises is False
        assert "fcntl" in s.reason


# ── pure core ───────────────────────────────────────────────────────────────


class TestShardNaming:
    def test_slug_is_filename_safe(self):
        assert slugify("Access Control / Auth") == "access-control-auth"
        assert slugify("   ") == "unnamed-lane"

    def test_the_writer_token_is_in_the_path(self):
        # Keying by lane alone would let two containers retrying the same lane
        # overwrite each other whole — the lost update again, bigger.
        a = shard_filename("oracle", "hostA-1")
        b = shard_filename("oracle", "hostB-1")
        assert a != b

    def test_writer_id_is_overridable(self):
        with patch.dict(os.environ, {"AUDIT_CORE_P4_WRITER": "container-7"}):
            assert writer_id() == "container-7"

    def test_shards_live_in_their_own_subdirectory(self, tmp_path):
        # A sibling `*.json` would be read as a phase artefact by the render and
        # validate passes that glob the phase dir.
        assert shard_dir(tmp_path).parent == tmp_path
        assert shard_path(tmp_path, "oracle").parent == shard_dir(tmp_path)


class TestPureCore:
    def test_none_means_not_supplied_and_is_dropped(self):
        # The recorders treat a missing key and an explicit None the same way
        # (#2351); keeping the Nones would let a merge reset fields the lane
        # never mentioned.
        assert clean_fields({"a": 1, "b": None}) == {"a": 1}

    def test_merge_order_is_deterministic(self):
        shards = [
            LaneShard("oracle", "h2"), LaneShard("access", "h1"),
            LaneShard("oracle", "h1"),
        ]
        assert [(s.lane, s.writer) for s in merge_order(shards)] == [
            ("access", "h1"), ("oracle", "h1"), ("oracle", "h2")]

    def test_a_local_key_resolves_to_the_allocated_id(self):
        assert resolve_finding_ref("L-002", {"L-002": "F-007"}) == "F-007"

    def test_an_unknown_reference_passes_through_untouched(self):
        # It is either a real id from a previous merge or a caller mistake;
        # blanking it would orphan the candidate silently.
        assert resolve_finding_ref("F-003", {}) == "F-003"
        assert resolve_finding_ref(None, {}) == ""

    @pytest.mark.parametrize("raw", [
        None, [], "x", {}, {"lane": "a"}, {"lane": 1, "writer": "w", "records": []},
        {"lane": "a", "writer": "w", "records": "nope"},
    ])
    def test_a_malformed_shard_is_dropped_not_raised_on(self, raw):
        # A shard is written by another process, possibly mid-crash. Taking the
        # merge down over one would lose every OTHER lane's findings.
        assert parse_shard(raw) is None

    def test_unknown_record_kinds_are_skipped(self):
        shard = parse_shard({"lane": "a", "writer": "w", "records": [
            {"kind": "nonsense", "localId": "L-001", "fields": {}},
            {"kind": KIND_FINDING, "localId": "L-002", "fields": {"title": "t"}},
        ]})
        assert [r.kind for r in shard.records] == [KIND_FINDING]


# ── the acceptance criteria ─────────────────────────────────────────────────


def _shard_write(args: tuple[str, int]) -> None:
    """One 'container': its own writer id, its own lane, its own path."""
    out, i = args
    os.environ["AUDIT_CORE_P4_WRITER"] = f"container-{i}"
    add_finding(
        Path(out),
        lane_shard=f"lane-{i}",
        lane=f"lane-{i}",
        title=f"finding {i}",
        file=f"src/C{i}.sol",
        line=i + 1,
        description=f"lane {i} recorded this",
    )


def _run_lanes(out: Path, n: int = _N_LANES) -> None:
    ctx = mp.get_context("fork" if hasattr(os, "fork") else "spawn")
    with ctx.Pool(processes=n) as pool:
        pool.map(_shard_write, [(str(out), i) for i in range(n)])


class TestDistributedFanOut:
    def test_n_lanes_produce_n_findings(self, tmp_path):
        _run_lanes(tmp_path)
        # Nothing has touched the shared artefact yet — that is the guarantee.
        assert not (tmp_path / "findings.json").exists()

        result = merge_lane_shards(tmp_path)
        assert result.findings == _N_LANES

        data = json.loads((tmp_path / "findings.json").read_text())
        assert len(data["findings"]) == _N_LANES
        assert {f["title"] for f in data["findings"]} == {
            f"finding {i}" for i in range(_N_LANES)}

    def test_ids_do_not_collide(self, tmp_path):
        # Id allocation happens once, in the merge, so lanes that never shared a
        # filesystem cannot both mint F-007.
        _run_lanes(tmp_path)
        merge_lane_shards(tmp_path)
        data = json.loads((tmp_path / "findings.json").read_text())
        ids = [f["id"] for f in data["findings"]]
        assert len(set(ids)) == len(ids) == _N_LANES
        assert data["nextFindingSeq"] == _N_LANES + 1

    def test_it_is_repeatable(self, tmp_path):
        # A race that only sometimes loses a record is still a race, so one
        # green run proves nothing.
        for round_no in range(3):
            out = tmp_path / f"round{round_no}"
            _run_lanes(out)
            merge_lane_shards(out)
            data = json.loads((out / "findings.json").read_text())
            assert len(data["findings"]) == _N_LANES, f"round {round_no}"

    def test_it_holds_with_no_locking_at_all(self, tmp_path):
        # The acceptance criterion spelled out: a test that does not rely on
        # flock working. With locking disabled outright, sharded writers still
        # produce every record, because no two of them share a path.
        with patch("audit_core.filelock.lock_supported", return_value=False):
            for i in range(6):
                record_to_shard(
                    tmp_path, f"lane-{i}", KIND_FINDING,
                    {"title": f"t{i}", "file": f"C{i}.sol", "line": 1},
                    writer=f"container-{i}",
                )
            result = merge_lane_shards(tmp_path)
        assert result.findings == 6

    def test_id_ordering_is_stable_across_merges(self, tmp_path):
        # The merge allocates every id, so its replay order IS the assignment.
        # Two merges over the same shard set must agree, or "repeatably" means
        # nothing.
        def build(root: Path) -> dict:
            for i in range(5):
                record_to_shard(root, f"lane-{i}", KIND_FINDING,
                                {"title": f"t{i}", "file": f"C{i}.sol", "line": 1},
                                writer="w")
            merge_lane_shards(root)
            return json.loads((root / "findings.json").read_text())

        a, b = build(tmp_path / "a"), build(tmp_path / "b")
        assert [(f["id"], f["title"]) for f in a["findings"]] == \
               [(f["id"], f["title"]) for f in b["findings"]]


class TestMergeSemantics:
    def test_a_promotion_resolves_its_shard_local_finding_key(self, tmp_path):
        # A lane cannot know the global id, so it promotes by the local key of
        # the finding it recorded moments earlier. Guessing F-00N would point
        # the candidate at whichever bug landed on that number.
        record_to_shard(tmp_path, "oracle", KIND_FINDING,
                        {"title": "stale price", "file": "src/O.sol", "line": 42},
                        writer="w")
        record_to_shard(tmp_path, "oracle", KIND_CANDIDATE,
                        {"findingId": "L-001", "title": "stale price",
                         "severity": "high", "attackPath": "read stale, borrow"},
                        writer="w")
        merge_lane_shards(tmp_path)

        findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
        cands = json.loads(
            (tmp_path / "exploit-candidates.json").read_text())["candidates"]
        assert cands[0]["findingId"] == findings[0]["id"]
        assert cands[0]["findingId"].startswith("F-")

    def test_local_keys_do_not_leak_between_shards(self, tmp_path):
        # Every shard numbers from L-001. Carrying the map across shards would
        # resolve one lane's promotion to another lane's finding.
        record_to_shard(tmp_path, "a-lane", KIND_FINDING,
                        {"title": "finding A", "file": "src/A.sol", "line": 1},
                        writer="w")
        record_to_shard(tmp_path, "z-lane", KIND_FINDING,
                        {"title": "finding Z", "file": "src/Z.sol", "line": 1},
                        writer="w")
        record_to_shard(tmp_path, "z-lane", KIND_CANDIDATE,
                        {"findingId": "L-001", "title": "finding Z",
                         "severity": "high", "attackPath": "x"},
                        writer="w")
        merge_lane_shards(tmp_path)

        findings = {f["title"]: f["id"]
                    for f in json.loads(
                        (tmp_path / "findings.json").read_text())["findings"]}
        cands = json.loads(
            (tmp_path / "exploit-candidates.json").read_text())["candidates"]
        assert cands[0]["findingId"] == findings["finding Z"]

    def test_all_four_record_kinds_round_trip(self, tmp_path):
        add_finding(tmp_path, lane_shard="lane", title="t", file="A.sol", line=1)
        add_suspicious_site(tmp_path, lane_shard="lane", file="A.sol",
                            function="f", reason="looks odd")
        add_untested_invariant(tmp_path, lane_shard="lane",
                               description="totalSupply is conserved",
                               category="accounting")
        promote_to_exploit_candidate(
            tmp_path, lane_shard="lane", findingId="L-001", title="t",
            severity="high", attackPath="p")

        result = merge_lane_shards(tmp_path)
        assert (result.findings, result.sites, result.candidates,
                result.invariants) == (1, 1, 1, 1)
        for name in ("findings", "suspicious-sites", "exploit-candidates",
                     "untested-invariants"):
            assert (tmp_path / f"{name}.json").is_file()

    def test_merged_shards_are_cleared_so_a_second_merge_is_a_no_op(self, tmp_path):
        record_to_shard(tmp_path, "lane", KIND_FINDING,
                        {"title": "t", "file": "A.sol", "line": 1}, writer="w")
        merge_lane_shards(tmp_path)
        again = merge_lane_shards(tmp_path)
        assert again.status == "no-shards"
        assert len(json.loads(
            (tmp_path / "findings.json").read_text())["findings"]) == 1

    def test_keep_shards_leaves_them_in_place(self, tmp_path):
        record_to_shard(tmp_path, "lane", KIND_FINDING,
                        {"title": "t", "file": "A.sol", "line": 1}, writer="w")
        merge_lane_shards(tmp_path, clear=False)
        shards, _ = read_shards(tmp_path)
        assert len(shards) == 1

    def test_an_unreadable_shard_is_reported_not_swallowed(self, tmp_path):
        # "empty != clean": records that did not make it must be visible, or a
        # thinner findings.json reads as a cleaner audit.
        record_to_shard(tmp_path, "good", KIND_FINDING,
                        {"title": "t", "file": "A.sol", "line": 1}, writer="w")
        bad = shard_dir(tmp_path) / "broken.w.json"
        bad.write_text("{ truncated", encoding="utf-8")

        result = merge_lane_shards(tmp_path)
        assert result.findings == 1
        assert result.unreadableShards == [str(bad)]
        assert result.degraded is True
        assert "NOT" in result.notes

    def test_no_shards_is_not_degraded(self, tmp_path):
        # The normal single-host case: nothing to merge is not a failure.
        result = merge_lane_shards(tmp_path)
        assert result.status == "no-shards"
        assert result.degraded is False

    def test_a_bad_record_does_not_cost_the_other_lanes_theirs(self, tmp_path):
        record_to_shard(tmp_path, "a", KIND_FINDING,
                        {"title": "good", "file": "A.sol", "line": 1}, writer="w")
        # An unknown field is a TypeError out of the recorder at merge time.
        record_to_shard(tmp_path, "b", KIND_FINDING,
                        {"nonsenseField": "x"}, writer="w")
        result = merge_lane_shards(tmp_path)
        assert result.findings == 1
        assert len(result.errors) == 1
        assert result.degraded is True


class TestSingleHostBehaviourUnchanged:
    def test_no_shard_means_the_shared_artefact_is_written_directly(self, tmp_path):
        # The record passes through a shard (AUDIT-207), but the caller sees what
        # it always saw: a real id, in the shared artefact, with nothing left over.
        add_finding(tmp_path, title="t", file="A.sol", line=1, severity="high")
        data = json.loads((tmp_path / "findings.json").read_text())
        assert data["findings"][0]["id"] == "F-001"
        assert read_shards(tmp_path) == ([], [])
        assert pending_records(tmp_path) == 0

    def test_shard_route_is_empty_on_a_serialising_store(self, tmp_path):
        assert shard_route(tmp_path, "") == ""

    def test_a_store_that_cannot_serialise_routes_to_a_shard_automatically(
            self, tmp_path):
        # Not raising and not racing: on a store with no working lock the
        # shared-artefact path is a guaranteed silent lost update, so the record
        # goes somewhere safe instead. Losing the finding to a race and refusing
        # to record it are the same loss.
        with patch(
            "audit_core.filelock.store_locking",
            return_value=StoreLocking(False, "none", SCOPE_HOST, "no locks"),
        ):
            lane = shard_route(tmp_path, "")
            assert lane
            add_finding(tmp_path, lane_shard=lane, title="t", file="A.sol", line=1)
        assert not (tmp_path / "findings.json").exists()

        result = merge_lane_shards(tmp_path)
        assert result.findings == 1
        assert json.loads(
            (tmp_path / "findings.json").read_text())["findings"][0]["id"] == "F-001"

    def test_the_merge_writes_through_the_locked_recorders(self, tmp_path):
        # The merge must not route back into a shard on an unserialisable store,
        # or it would fold nothing, forever.
        record_to_shard(tmp_path, "lane", KIND_FINDING,
                        {"title": "t", "file": "A.sol", "line": 1}, writer="w")
        with patch(
            "audit_core.filelock.store_locking",
            return_value=StoreLocking(False, "none", SCOPE_HOST, "no locks"),
        ):
            result = merge_lane_shards(tmp_path)
        assert result.findings == 1
        assert (tmp_path / "findings.json").is_file()


class TestShardRecordShape:
    def test_a_shard_carries_no_allocated_id(self, tmp_path):
        # A lane cannot know the global sequence, and two lanes guessing is how
        # ids collide. Local keys only.
        shard = record_to_shard(tmp_path, "lane", KIND_FINDING,
                                {"title": "t", "file": "A.sol", "line": 1},
                                writer="w")
        assert isinstance(shard.records[0], ShardRecord)
        assert shard.records[0].localId.startswith("L-001-")
        assert "id" not in shard.records[0].fields

    def test_local_keys_increment_within_a_shard(self, tmp_path):
        for i in range(3):
            shard = record_to_shard(tmp_path, "lane", KIND_FINDING,
                                    {"title": f"t{i}", "file": "A.sol", "line": i},
                                    writer="w")
        assert [r.localId[:5] for r in shard.records] == ["L-001", "L-002", "L-003"]
        assert len({r.localId for r in shard.records}) == 3

    def test_an_unknown_kind_is_rejected_at_the_call_site(self, tmp_path):
        with pytest.raises(ValueError, match="unknown shard record kind"):
            record_to_shard(tmp_path, "lane", "nope", {}, writer="w")


class TestTheCallerGetsItsLocalKeyBack:
    """A lane that cannot see its own `localId` cannot promote its own finding.

    The global `F-00N` does not exist until the merge allocates it, so the
    shard-local key is the lane's only handle. Returning the typed collection
    alone drops it (`_rows_to_models` keeps only model fields), which is why
    both shells return the shard beside the record.
    """

    def test_the_mcp_tool_returns_the_shard_with_its_local_ids(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import _recorded

        add_finding(tmp_path, lane_shard="oracle", title="t", file="A.sol", line=1)
        out = asyncio.run(
            _recorded(tmp_path / "findings.json", {"findings": []}, "oracle", None))
        assert out["sharded"] is True
        assert out["laneShard"] == "oracle"
        assert out["mergeWith"] == "merge_lane_shards"
        assert out["shard"]["records"][-1]["localId"].startswith("L-001-")

    def test_a_promotion_by_that_key_resolves_after_the_merge(self, tmp_path):
        # End to end through the public recorders: record, read the key back,
        # promote by it, merge.
        import asyncio

        from audit_core.mcp_server import _recorded

        add_finding(tmp_path, lane_shard="oracle", title="stale price",
                    file="src/O.sol", line=42)
        out = asyncio.run(
            _recorded(tmp_path / "findings.json", {}, "oracle", None))
        key = out["shard"]["records"][-1]["localId"]

        promote_to_exploit_candidate(
            tmp_path, lane_shard="oracle", findingId=key, title="stale price",
            severity="high", attackPath="read stale, borrow")
        merge_lane_shards(tmp_path)

        findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
        cands = json.loads(
            (tmp_path / "exploit-candidates.json").read_text())["candidates"]
        assert cands[0]["findingId"] == findings[0]["id"] != key

    def test_an_unsharded_call_still_reads_the_artefact_back(self, tmp_path):
        import asyncio

        from audit_core.mcp_server import _recorded

        add_finding(tmp_path, title="t", file="A.sol", line=1)
        out = asyncio.run(
            _recorded(tmp_path / "findings.json", {"findings": []}, "", None))
        # #2347/#2380: the persisted bytes, not the typed re-serialisation.
        assert "sharded" not in out
        assert out["findings"][0]["id"] == "F-001"


_LANE_SCRIPT = """
import sys
from pathlib import Path
from audit_core.phases.p4_manual_review import manual_findings as m
out, lane, n = Path(sys.argv[1]), sys.argv[2], int(sys.argv[3])
for i in range(n):
    r = m.add_finding(out, lane=lane, title=f"{lane}-{i}", file=f"{lane}.sol", line=i)
    fid = next(f.id for f in r.findings if f.title == f"{lane}-{i}")
    m.promote_to_exploit_candidate(out, findingId=fid, title=f"{lane}-{i}",
                                   severity="high", attackPath="x")
    m.add_untested_invariant(out, description=f"{lane}-{i}", category="accounting")
"""


class TestTenParallelWriters:
    """AUDIT-207: ten lanes, no lane argument, nothing lost and nothing queued."""

    LANES, EACH = 10, 5

    def _check(self, out: Path, procs: list[subprocess.Popen]) -> None:
        for proc in procs:
            _, err = proc.communicate(timeout=60)
            assert proc.returncode == 0, err
        want = {f"lane{n}-{i}" for n in range(self.LANES) for i in range(self.EACH)}
        findings = json.loads((out / "findings.json").read_text())["findings"]
        assert {f["title"] for f in findings} == want
        assert len(findings) == len({f["id"] for f in findings}) == len(want)
        ids = {f["title"]: f["id"] for f in findings}
        cands = json.loads((out / "exploit-candidates.json").read_text())["candidates"]
        assert {c["title"]: c["findingId"] for c in cands} == ids
        invs = json.loads((out / "untested-invariants.json").read_text())["invariants"]
        assert len({i["id"] for i in invs}) == len(invs) == len(want)
        assert pending_records(out) == 0
        assert not list(shard_dir(out).glob("*.json"))

    def _argv(self, out: Path, n: int) -> list[str]:
        return [sys.executable, "-c", _LANE_SCRIPT, str(out), f"lane{n}", str(self.EACH)]

    def test_local_processes(self, tmp_path):
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")}
        self._check(tmp_path, [subprocess.Popen(
            self._argv(tmp_path, n), env=env, stderr=subprocess.PIPE, text=True)
            for n in range(self.LANES)])

    @pytest.mark.skipif(not shutil.which("bwrap"), reason="needs bubblewrap")
    def test_containers_that_share_a_hostname_and_a_pid(self, tmp_path):
        # Every lane is pid 2 on host "lane", which is all the old writer id had.
        env = {**os.environ, "PYTHONPATH": str(Path(__file__).parents[1] / "src")}
        box = ["bwrap", "--dev-bind", "/", "/", "--unshare-pid", "--unshare-uts",
               "--hostname", "lane", "--proc", "/proc"]
        if subprocess.run([*box, "true"], capture_output=True).returncode:
            pytest.skip("bubblewrap cannot create namespaces here")
        self._check(tmp_path, [subprocess.Popen(
            [*box, *self._argv(tmp_path, n)], env=env, stderr=subprocess.PIPE, text=True)
            for n in range(self.LANES)])


class TestTheFold:
    def test_a_finding_is_nameable_from_another_shard_after_the_fold(self, tmp_path):
        shard = record_to_shard(tmp_path, "a", KIND_FINDING,
                                {"title": "t", "file": "A.sol", "line": 1}, writer="w1")
        merge_lane_shards(tmp_path)
        record_to_shard(tmp_path, "a", KIND_CANDIDATE,
                        {"findingId": shard.records[0].localId, "title": "t"}, writer="w2")
        merge_lane_shards(tmp_path)
        cand, = json.loads((tmp_path / "exploit-candidates.json").read_text())["candidates"]
        assert cand["findingId"] == "F-001"

    def test_a_kept_shard_is_not_folded_twice(self, tmp_path):
        record_to_shard(tmp_path, "a", KIND_SITE, {"file": "A.sol", "reason": "r"}, writer="w")
        assert merge_lane_shards(tmp_path, clear=False).merged == 1
        assert merge_lane_shards(tmp_path, clear=False).merged == 0

    def test_a_refused_record_raises_and_costs_nobody_else(self, tmp_path):
        with pytest.raises(ValueError, match="severity"):
            add_finding(tmp_path, title="bad", severity="very bad")
        add_finding(tmp_path, title="good", severity="high")
        rows = json.loads((tmp_path / "findings.json").read_text())["findings"]
        assert [r["title"] for r in rows] == ["good"]

    def test_a_corrupt_artefact_keeps_the_record_until_it_is_repaired(self, tmp_path):
        (tmp_path / "findings.json").write_text("{broken")
        with pytest.raises(ValueError, match="refusing to overwrite"):
            add_finding(tmp_path, title="t", file="A.sol", line=1)
        assert pending_records(tmp_path) == 1
        (tmp_path / "findings.json").unlink()
        assert merge_lane_shards(tmp_path).findings == 1

    def test_a_dead_writers_claim_is_evicted(self, tmp_path):
        claim = shard_dir(tmp_path) / ".merge" / "claim"
        claim.parent.mkdir(parents=True)
        claim.write_text("a writer that was killed")
        os.utime(claim, (time.time() - 3600,) * 2)
        started = time.monotonic()
        add_finding(tmp_path, title="t", file="A.sol", line=1)
        assert time.monotonic() - started < 5
        assert not claim.exists()

    def test_validate_reports_a_lane_nobody_merged(self, tmp_path):
        from audit_core.validate import validate_audit_output

        p4 = tmp_path / "p4_manual_review"
        add_finding(p4, lane_shard="oracle", title="t", file="A.sol", line=1)
        messages = str(validate_audit_output(tmp_path)["issues"])
        assert "merge-lane-shards" in messages
        merge_lane_shards(p4)
        assert "merge-lane-shards" not in str(validate_audit_output(tmp_path)["issues"])

    def test_p4_manual_review_has_zero_artifact_lock_usage(self):
        """AUDIT-207: no p4_manual_review module imports or calls per-host artifact_lock."""
        import ast

        p4_dir = Path(__file__).resolve().parents[1] / "src" / "audit_core" / "phases" / "p4_manual_review"
        offenders: list[str] = []
        for py in sorted(p4_dir.glob("*.py")):
            tree = ast.parse(py.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "audit_core.filelock":
                    if any(alias.name == "artifact_lock" for alias in node.names):
                        offenders.append(f"{py.name}: imports artifact_lock")
                elif isinstance(node, ast.Name) and node.id == "artifact_lock":
                    offenders.append(f"{py.name}: references artifact_lock")
                elif isinstance(node, ast.Attribute) and node.attr == "artifact_lock":
                    offenders.append(f"{py.name}: references .artifact_lock")
        assert offenders == [], f"residual artifact_lock in p4_manual_review: {offenders}"

    def test_finding_proposals_and_recorders_work_without_flock(self, tmp_path):
        """AUDIT-207: apply_finding_proposals and recorders coordinate via cross-host claim."""
        from audit_core.phases.p4_manual_review.finding_proposals import apply_finding_proposals

        with patch("audit_core.filelock.artifact_lock", side_effect=AssertionError("must not use artifact_lock")):
            add_finding(tmp_path, title="confirmed", file="A.sol", line=1, severity="high")
            res = apply_finding_proposals(
                [
                    {"title": "proposed-1", "file": "B.sol", "line": 10, "severity": "medium", "description": "desc"},
                    {"kind": "suspicious-site", "file": "C.sol", "function": "foo", "reason": "check"},
                ],
                output_dir=tmp_path,
            )
            assert res["addedCount"] == 2
        findings = json.loads((tmp_path / "findings.json").read_text())["findings"]
        assert {f["title"] for f in findings} == {"confirmed", "proposed-1"}
        sites = json.loads((tmp_path / "suspicious-sites.json").read_text())["sites"]
        assert len(sites) == 1
