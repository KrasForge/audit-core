"""Phase 5 — sample provenance for the dynamic invariant miner (#3353, #3354).

The miner is built. ``logic/absint/invariant_synth`` mines conservation,
ordering, bounds and monotonicity over a ``list[dict]`` of observed states,
guards the degenerate case with ``_MIN_DISTINCT_STATES``, marks every seed
``verified: False`` and routes the pool through the Houdini inductiveness filter.
What was missing is where the states come from. Its only suppliers were
``samples_from_forge_json`` / ``samples_from_decoded_logs`` — the Foundry fuzz
lane — so the miner only ever saw states a random sequencer reached. That is
broad and unrealistic: good for what *can* break, blind to what *did* happen.

This module adds the two on-chain suppliers, and the transition model that lets
what they produce actually be promoted:

**Fork history (#3353)** — replay the deployed target's historical transactions
and capture the storage state each one left behind. "In 400k blocks
``totalAssets >= totalSupply`` never once broke" is a far stronger prior than 256
random runs.

**Block deltas (#3354)** — the cheaper half: read the tracked slots at a range of
block heights, no replay and no VM. It sees committed states only, never an
intra-transaction one, and in exchange it costs an archival ``getStorageAt`` per
slot per height. Fee-accumulator monotonicity, exchange-rate floors and TVL trend
bounds are all visible in the *sequence* of committed states.

The discipline both inherit, without exception
----------------------------------------------
A mainnet-mined invariant is the most dangerous kind of false green: "held on
mainnet for two years" reads as truth and is still just a bigger sample. So

* every seed stays ``verified: False`` — the suppliers hand the miner states, and
  the miner's own ``to_seed`` is what stamps that;
* a seed is a candidate routed through Houdini / discharge, never a finding and
  never a harness assertion until it is inductively confirmed;
* the distinct-state guard is honoured *here* as well as in the miner: a range
  over which nothing moved reports that nothing moved, which is not the same
  statement as "this cell is constant".

Two corrections to how the on-chain half was expected to wire up, both worth
recording because they change what a caller has to supply. ``fork_delta`` (p1)
resolves the *upstream base contract* a fork was taken from; it does not resolve
a deployed address. The address comes from ``scope.json``'s ``chains[].addresses``
— the same place ``fork_testing`` binds its fork targets from. What ``fork_delta``
does contribute is the **changed surface**, which is what
:func:`changed_surface_cells` reads to rank seeds over modified code first.

Functional core / imperative shell: the ``samples_from_*`` functions take
already-fetched readings and are pure, so they are testable without a node. The
``collect_*`` shells own the ``cast`` invocations and no-op with a
``skippedReason`` when the binary, the RPC or the address is missing.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from audit_core.logic.absint.invariant_synth import (
    MIN_DISTINCT_STATES,
    distinct_states,
)
from audit_core.runner import run, which

PHASE = "5.1s"

#: A 32-byte storage word as ``cast storage`` prints it.
_WORD_RE = re.compile(r"\A0x[0-9a-fA-F]{1,64}\Z")
#: A 20-byte address.
_ADDR_RE = re.compile(r"\A0x[0-9a-fA-F]{40}\Z")
#: An identifier inside a changed-hunk snippet.
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


@dataclass(frozen=True, slots=True)
class SampleSet:
    """Observed states from one supplier, with why it produced what it did.

    ``status == "skipped"`` is a supplier that never ran (no ``cast``, no RPC, no
    address); ``status == "run"`` with no samples is a supplier that ran and
    observed nothing. Collapsing the two is the "empty != clean" failure, and it
    matters more here than usual: an empty sample set makes the miner decline,
    and a reader has to be able to tell "there was no trend" from "nobody looked".
    """

    samples: tuple[dict, ...] = ()
    source: str = ""
    ordered: bool = False
    status: str = "skipped"      # run | skipped
    skippedReason: str = ""
    distinctStates: int = 0
    cells: tuple[str, ...] = ()
    droppedCells: tuple[str, ...] = ()
    notes: str = ""

    @property
    def trending(self) -> bool:
        """Whether the range holds enough distinct states to mine a trend."""
        return self.distinctStates >= MIN_DISTINCT_STATES

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "status": self.status,
            "skippedReason": self.skippedReason,
            "sampleCount": len(self.samples),
            "distinctStates": self.distinctStates,
            "ordered": self.ordered,
            "cells": list(self.cells),
            "droppedCells": list(self.droppedCells),
            "notes": self.notes,
        }


@dataclass(frozen=True, slots=True)
class SampleProvenance:
    """Every supplier that was asked, and the merged sample list handed on."""

    samples: tuple[dict, ...] = ()
    ordered: bool = False
    suppliers: tuple[SampleSet, ...] = ()

    def to_dict(self) -> dict:
        return {
            "sampleCount": len(self.samples),
            "ordered": self.ordered,
            "suppliers": [s.to_dict() for s in self.suppliers],
        }


def _word_to_int(value: object) -> int | None:
    """A storage word as an int, or None when it is not one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def _named(slot: str, slot_names: Mapping[str, str] | None) -> str:
    """The layout's name for *slot*, or a stable synthetic one.

    A raw slot number is unusable downstream: ``render_predicate`` binds a mined
    variable to a zero-arg getter of the same name, so ``slot_0 <= slot_1`` can
    never be promoted while ``fees <= totalAssets`` can. The names come from
    ``storage_layout_viz``; a slot the layout does not cover keeps a synthetic
    name so it is still minable *relative to itself* (monotonicity) rather than
    dropped outright.
    """
    name = str((slot_names or {}).get(slot) or "").strip()
    if name:
        return name
    key = str(slot).strip().lower()
    if key.startswith("0x"):
        key = key[2:].lstrip("0") or "0"
    return f"slot_{key}"


def slot_names_from_layout(
    visualizations: Mapping | None, contract: str = "",
) -> dict[str, str]:
    """``{slot: variable name}`` from ``visualizations.json``'s storage maps.

    Reads ``storageMaps[].slots[]`` — the ``storage_layout_viz`` (1.7.2) output —
    so a sampled cell carries the protocol's own vocabulary. Restricted to
    *contract* when one is given; otherwise the first map that names a slot wins,
    which matters because two contracts in one tree both use slot 0.
    """
    out: dict[str, str] = {}
    maps = (visualizations or {}).get("storageMaps")
    if not isinstance(maps, list):
        return out
    for entry in maps:
        if not isinstance(entry, Mapping):
            continue
        if contract and str(entry.get("contract") or "") != contract:
            continue
        slots = entry.get("slots")
        if not isinstance(slots, list):
            continue
        for slot in slots:
            if not isinstance(slot, Mapping):
                continue
            key = str(slot.get("slot") or "").strip()
            name = str(slot.get("label") or slot.get("name") or "").strip()
            if key and name:
                out.setdefault(key, name)
    return out


def _common_cells(states: Sequence[Mapping[str, int]]) -> tuple[list[str], list[str]]:
    """``(cells present in every state, cells present in only some)``.

    The miner intersects the keys of its samples to decide what is minable, so a
    single reading that missed one slot silently removes that slot from EVERY
    relation the run could have found. Doing the intersection here instead makes
    the loss visible: the dropped cells are reported rather than quietly
    subtracted from the result.
    """
    if not states:
        return [], []
    common = set(states[0])
    seen = set(states[0])
    for s in states[1:]:
        common &= set(s)
        seen |= set(s)
    return sorted(common), sorted(seen - common)


def _finish(
    states: list[dict], *, source: str, ordered: bool, note: str = "",
) -> SampleSet:
    """Intersect, score and describe a supplier's raw per-observation states."""
    cells, dropped = _common_cells(states)
    samples = [{c: s[c] for c in cells} for s in states] if cells else []
    n = distinct_states(samples)
    notes = note
    if samples and n < MIN_DISTINCT_STATES:
        # NOT "these cells are constant". A constant across the sampled range is
        # an observation about the range; asserting it as an invariant is the
        # exact spurious-constant failure `_MIN_DISTINCT_STATES` exists to stop.
        trend = (
            f"no trend observed: {len(samples)} observation(s) collapse to "
            f"{n} distinct state(s), so nothing moved across the sampled range "
            f"and no invariant is mined from it")
        notes = f"{notes}; {trend}" if notes else trend
    if dropped:
        miss = (
            f"{len(dropped)} cell(s) were not present in every observation and "
            f"were dropped from the sample set ({', '.join(dropped[:5])})")
        notes = f"{notes}; {miss}" if notes else miss
    return SampleSet(
        samples=tuple(samples), source=source, ordered=ordered, status="run",
        distinctStates=n, cells=tuple(cells), droppedCells=tuple(dropped),
        notes=notes or f"{len(samples)} observed state(s) from {source}")


# ── #3354 statistical delta aggregation: slots across sequential blocks ──────


def samples_from_block_deltas(
    readings: Sequence[Mapping],
    *,
    slot_names: Mapping[str, str] | None = None,
) -> SampleSet:
    """Sequential-block storage readings → the miner's ``list[dict]`` (#3354).

    Each reading is ``{"block": int, "slots": {slot: word}}`` as the shell read
    it back from ``eth_getStorageAt``. One sample per block, ordered ascending,
    so the miner's monotonicity pass has a real step sequence to work over.

    The block height is deliberately NOT a sample cell. It increases by
    construction, so including it would mine ``block is non-decreasing`` — a
    property of the chain, emitted as though it were a property of the protocol,
    and every pairwise relation against it would be an artefact of the sampling.
    """
    ordered_readings = sorted(
        (r for r in readings if isinstance(r, Mapping)),
        key=lambda r: _word_to_int(r.get("block")) or 0,
    )
    states: list[dict] = []
    for reading in ordered_readings:
        slots = reading.get("slots")
        if not isinstance(slots, Mapping):
            continue
        state: dict = {}
        for slot, value in slots.items():
            n = _word_to_int(value)
            if n is not None:
                state[_named(str(slot), slot_names)] = n
        if state:
            states.append(state)
    if not states:
        return SampleSet(
            source="block-deltas", status="skipped",
            skippedReason="no readable storage word in any block reading, so "
                          "there is no observed state to mine")
    return _finish(states, source="block-deltas", ordered=True)


# ── #3353 Trace2Inv: replayed historical transactions ────────────────────────


def samples_from_fork_history(
    baseline: Mapping,
    diffs: Sequence[Mapping],
    *,
    slot_names: Mapping[str, str] | None = None,
) -> SampleSet:
    """Replayed historical transactions → the miner's ``list[dict]`` (#3353).

    *baseline* is the tracked slots as they stood before the first replayed
    transaction; *diffs* is one ``{"tx", "block", "post": {slot: word}}`` per
    replayed transaction, holding only the slots that transaction CHANGED — the
    shape ``debug_traceTransaction`` returns with the prestate tracer in diff
    mode.

    The fold is what turns a diff stream into states. A diff alone is a partial
    observation, and the miner intersects its samples' keys, so feeding the
    diffs raw would leave only the cells every transaction happened to touch.
    Applying each diff onto a carried-forward baseline reconstructs the full
    tracked state after each transaction, which is what actually held on chain.

    Only slots the baseline tracks are followed. A transaction that writes a slot
    outside that set is still a replayed transaction — it simply contributes no
    new cell, because a cell that appears halfway through the history is the
    partial-observation problem again.
    """
    tracked: dict[str, str] = {}
    state: dict = {}
    for slot, value in (baseline or {}).items():
        n = _word_to_int(value)
        if n is None:
            continue
        name = _named(str(slot), slot_names)
        tracked[str(slot)] = name
        state[name] = n
    if not state:
        return SampleSet(
            source="fork-history", status="skipped",
            skippedReason="no baseline storage state was read, so a replayed "
                          "transaction's diff cannot be folded into a full state")
    states: list[dict] = [dict(state)]
    replayed = 0
    for diff in diffs:
        if not isinstance(diff, Mapping):
            continue
        post = diff.get("post")
        if not isinstance(post, Mapping):
            continue
        replayed += 1
        for slot, value in post.items():
            tracked_name = tracked.get(str(slot))
            n = _word_to_int(value)
            if tracked_name is not None and n is not None:
                state[tracked_name] = n
        states.append(dict(state))
    return _finish(
        states, source="fork-history", ordered=True,
        note=f"{replayed} historical transaction(s) replayed onto a "
             f"{len(tracked)}-slot baseline")


# ── the changed surface: which mined relations to fuzz first ────────────────


def changed_surface_cells(fork_delta: Mapping | None) -> frozenset[str]:
    """Identifiers appearing in ``fork-delta.json``'s changed hunks.

    "The bug lives in the diff" with a property attached: a relation that held
    across the whole upstream history, over code the fork then modified, is the
    prime suspect. ``fork_delta`` resolves the upstream BASE, not a deployed
    address — the address comes from ``scope.json`` — so what it contributes here
    is the changed surface and nothing else. (#3353)
    """
    out: set[str] = set()
    for fork in (fork_delta or {}).get("forks") or []:
        if not isinstance(fork, Mapping):
            continue
        for hunk in fork.get("changedHunks") or []:
            if not isinstance(hunk, Mapping):
                continue
            if hunk.get("noise"):
                continue  # a rename/wording edit is not a changed surface
            out.update(_IDENT_RE.findall(str(hunk.get("snippet") or "")))
    return frozenset(out)


def prioritise_over_changed_surface(
    seeds: Sequence[Mapping], changed: frozenset[str],
) -> list[dict]:
    """Seeds whose variables touch the changed surface, ranked first. (#3353)

    Ranking only — nothing is dropped and no seed's ``verified`` changes. A seed
    over untouched code is still a candidate; it is simply not the one to spend
    the first fuzz budget on.
    """
    if not changed:
        return [dict(s) for s in seeds]
    ranked: list[tuple[int, int, dict]] = []
    for i, seed in enumerate(seeds):
        text = str(seed.get("invariant") or "")
        names = set(_IDENT_RE.findall(text))
        touches = sorted(names & changed)
        out = dict(seed)
        if touches:
            out["changedSurface"] = touches
        ranked.append((0 if touches else 1, i, out))
    ranked.sort(key=lambda t: (t[0], t[1]))
    return [seed for _rank, _i, seed in ranked]


# ── shell: the on-chain readers ─────────────────────────────────────────────


def _cast_available(skip_tools: bool) -> str:
    """``""`` when ``cast`` can be used, else the reason it cannot."""
    if skip_tools:
        return "skipped (--skip-tools)"
    if not which("cast"):
        return "cast not found on PATH (install Foundry: foundryup)"
    return ""


def _read_slot(
    repo: Path, address: str, slot: str, rpc_url: str, block: int | None,
    *, timeout: int,
) -> str:
    """One ``cast storage`` read, or ``""`` when it did not come back a word."""
    cmd = ["cast", "storage", address, slot, "--rpc-url", rpc_url]
    if block is not None:
        cmd += ["--block", str(block)]
    proc = run(cmd, cwd=repo, timeout=timeout)
    text = (proc.stdout or "").strip().splitlines()
    word = text[-1].strip() if text else ""
    return word if _WORD_RE.match(word) else ""


def collect_block_delta_samples(
    repo: Path,
    *,
    address: str,
    slots: Sequence[str],
    blocks: Sequence[int],
    rpc_url: str = "",
    slot_names: Mapping[str, str] | None = None,
    skip_tools: bool = False,
    timeout: int = 60,
) -> SampleSet:
    """Read *slots* of *address* at each of *blocks* over an archival RPC (#3354).

    A plain (non-archival) node answers ``eth_getStorageAt`` only for recent
    heights and errors otherwise; that error arrives here as an unreadable word,
    so a height that could not be read contributes no observation rather than a
    zero — a zero would be indistinguishable from a slot that genuinely holds 0
    and would fabricate a delta.
    """
    reason = _cast_available(skip_tools)
    if reason:
        return SampleSet(source="block-deltas", skippedReason=reason)
    if not _ADDR_RE.match(str(address or "")):
        return SampleSet(
            source="block-deltas",
            skippedReason="no deployed address in scope to sample: "
                          "chains[].addresses on scope.json is what binds one")
    if not rpc_url:
        return SampleSet(
            source="block-deltas",
            skippedReason="no archival RPC URL configured, and a plain node "
                          "cannot answer eth_getStorageAt at a historical height")
    if not slots or not blocks:
        return SampleSet(
            source="block-deltas",
            skippedReason="no tracked slot or no block range to sample: run "
                          "storage-layout-viz first so the slots are named")
    readings: list[dict] = []
    unread = 0
    for block in sorted({int(b) for b in blocks}):
        words: dict[str, str] = {}
        for slot in slots:
            word = _read_slot(
                Path(repo), address, str(slot), rpc_url, block, timeout=timeout)
            if word:
                words[str(slot)] = word
            else:
                unread += 1
        if words:
            readings.append({"block": block, "slots": words})
    result = samples_from_block_deltas(readings, slot_names=slot_names)
    if unread and result.status == "run":
        return replace(
            result,
            notes=f"{result.notes}; {unread} slot read(s) returned no word "
                  f"(a non-archival node cannot serve a historical height)")
    return result


def collect_fork_history_samples(
    repo: Path,
    *,
    address: str,
    slots: Sequence[str],
    tx_hashes: Sequence[str],
    baseline_block: int | None = None,
    rpc_url: str = "",
    slot_names: Mapping[str, str] | None = None,
    skip_tools: bool = False,
    timeout: int = 120,
) -> SampleSet:
    """Replay *tx_hashes* against the node and capture the target's state (#3353).

    The replay is the node's, through ``debug_traceTransaction`` with the
    prestate tracer in diff mode: it re-executes the transaction in its real
    historical context and reports the storage it changed. Running a local VM
    would add a fork substrate for no extra information, and the trace is the
    same replay ``fork_test`` would drive.

    The transaction set is an INPUT, like the RPC URL and block are for
    ``fork_testing``. Discovering it needs an explorer, which is a different
    dependency with a different failure mode; supplying it keeps this supplier
    deterministic and offline-testable.
    """
    reason = _cast_available(skip_tools)
    if reason:
        return SampleSet(source="fork-history", skippedReason=reason)
    if not _ADDR_RE.match(str(address or "")):
        return SampleSet(
            source="fork-history",
            skippedReason="no deployed address to replay history for: "
                          "chains[].addresses on scope.json is what binds one")
    if not rpc_url:
        return SampleSet(
            source="fork-history",
            skippedReason="no archival RPC URL configured, so historical "
                          "transactions cannot be replayed")
    if not tx_hashes:
        return SampleSet(
            source="fork-history",
            skippedReason="no historical transaction supplied to replay")
    if not slots:
        return SampleSet(
            source="fork-history",
            skippedReason="no tracked slot: run storage-layout-viz first so the "
                          "sampled cells carry the protocol's own names")

    repo = Path(repo)
    baseline: dict[str, str] = {}
    for slot in slots:
        word = _read_slot(
            repo, address, str(slot), rpc_url, baseline_block, timeout=timeout)
        if word:
            baseline[str(slot)] = word
    diffs: list[dict] = []
    for tx in tx_hashes:
        post = _trace_post_state(repo, str(tx), address, rpc_url, timeout=timeout)
        if post is not None:
            diffs.append({"tx": str(tx), "post": post})
    if not diffs:
        return SampleSet(
            source="fork-history",
            skippedReason="no transaction could be replayed: the node answered "
                          "no prestate trace (debug_traceTransaction is not "
                          "exposed, or the hashes are not on this chain)")
    return samples_from_fork_history(baseline, diffs, slot_names=slot_names)


_PRESTATE_ARGS = '{"tracer":"prestateTracer","tracerConfig":{"diffMode":true}}'


def _trace_post_state(
    repo: Path, tx: str, address: str, rpc_url: str, *, timeout: int,
) -> dict | None:
    """The target's changed storage after replaying *tx*, or None on any failure.

    None means "this transaction was not replayed"; an empty dict means "it was
    replayed and touched none of the target's storage". The second is a real
    observation (the state after it is the state before it) and the first is not,
    which is why they are different values rather than both falsy.
    """
    proc = run(
        ["cast", "rpc", "debug_traceTransaction", tx, _PRESTATE_ARGS,
         "--rpc-url", rpc_url],
        cwd=repo, timeout=timeout,
    )
    if proc.returncode != 0:
        return None
    return parse_prestate_post(proc.stdout or "", address)


def parse_prestate_post(raw: str, address: str) -> dict | None:
    """``{slot: word}`` for *address* in a prestate diff-mode trace. Pure.

    Tolerates both shapes a node may hand back: the bare ``{"pre": …, "post": …}``
    object and the same object wrapped in a JSON-RPC ``{"result": …}`` envelope.
    Anything else degrades to None rather than raising into the supplier.
    """
    text = (raw or "").strip()
    if not text:
        return None
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    if isinstance(data, Mapping) and isinstance(data.get("result"), Mapping):
        data = data["result"]
    if not isinstance(data, Mapping):
        return None
    post = data.get("post")
    if not isinstance(post, Mapping):
        return None
    key = str(address).lower()
    account = next(
        (v for k, v in post.items()
         if isinstance(v, Mapping) and str(k).lower() == key),
        None,
    )
    if account is None:
        return {}
    storage = account.get("storage")
    if not isinstance(storage, Mapping):
        return {}
    return {str(k): str(v) for k, v in storage.items()}


# ── the assembled supply, for derive_invariants ─────────────────────────────


@dataclass  # mutable builder: the shell appends one supplier at a time
class _Supply:
    samples: list[dict] = field(default_factory=list)
    suppliers: list[SampleSet] = field(default_factory=list)


def _forge_samples(raw_dirs: Iterable[Path]) -> SampleSet:
    """The existing fuzz-lane supplier, over whatever ``forge test --json`` left."""
    from audit_core.logic.absint.invariant_synth import samples_from_forge_json

    states: list[dict] = []
    read = 0
    for raw_dir in raw_dirs:
        if not raw_dir.is_dir():
            continue
        # `.txt` as well as `.json`: `runner.save_raw` pins the extension to
        # `.txt` whatever the content is, so globbing only `*.json` would never
        # find the `forge test --json` output the pipeline actually persists.
        # `samples_from_forge_json` degrades to no samples on anything that is
        # not that shape, so a genuine text log costs a parse and nothing else.
        for path in sorted([*raw_dir.glob("*.json"), *raw_dir.glob("*.txt")]):
            try:
                text = path.read_text(errors="replace")
            except OSError:
                continue
            found = samples_from_forge_json(text)
            if found:
                read += 1
                states.extend(found)
    if not states:
        return SampleSet(
            source="forge-fuzz",
            skippedReason="no `forge test --json` output under the run's raw/ "
                          "directory, so the fuzz lane supplied no state")
    return _finish(
        states, source="forge-fuzz", ordered=False,
        note=f"{read} forge JSON result file(s) read")


def gather_state_samples(
    repo: Path,
    output_dir: Path,
    *,
    scope: Mapping | None = None,
    visualizations: Mapping | None = None,
    address: str = "",
    slots: Sequence[str] = (),
    blocks: Sequence[int] = (),
    tx_hashes: Sequence[str] = (),
    rpc_url: str = "",
    skip_tools: bool = False,
) -> SampleProvenance:
    """Every available sample supplier, with each one's own verdict.

    Shell. The Foundry fuzz lane is always consulted (it costs a directory
    listing); the two on-chain suppliers run only when an address, an RPC and a
    slot set are all present, and record why they did not otherwise.

    Only suppliers that agree on their **cell vocabulary** are merged, and that
    is not a nicety. The miner takes the INTERSECTION of its samples' keys to
    decide what is minable, so concatenating a fuzz lane logging
    ``{totalAssets, totalSupply}`` onto a block sampler reading
    ``{fees, totalAssets}`` leaves one variable and deletes every relation either
    supplier could have supported on its own. The largest coherent group wins,
    and the others are reported unmerged with the reason rather than silently
    folded in.

    ``ordered`` is true only when every merged supplier produced an ordered step
    sequence. Monotonicity is the one relation that depends on sample order, and
    an order that came from concatenation is not a trace.
    """
    supply = _Supply()
    p5 = Path(output_dir) / "p5_dynamic_analysis"
    supply.suppliers.append(_forge_samples([p5 / "raw", Path(output_dir) / "raw"]))

    address = address or _first_scope_address(scope)
    names = slot_names_from_layout(visualizations)
    tracked = list(slots) or sorted(names)

    supply.suppliers.append(collect_fork_history_samples(
        repo, address=address, slots=tracked, tx_hashes=tx_hashes,
        rpc_url=rpc_url, slot_names=names, skip_tools=skip_tools))
    supply.suppliers.append(collect_block_delta_samples(
        repo, address=address, slots=tracked, blocks=blocks, rpc_url=rpc_url,
        slot_names=names, skip_tools=skip_tools))
    return _merge_coherent(supply.suppliers)


def _merge_coherent(suppliers: Sequence[SampleSet]) -> SampleProvenance:
    """Merge only the suppliers that share a cell vocabulary. Pure."""
    groups: dict[frozenset[str], list[SampleSet]] = {}
    for s in suppliers:
        if s.samples:
            groups.setdefault(frozenset(s.cells), []).append(s)
    if not groups:
        return SampleProvenance(suppliers=tuple(suppliers))
    best = max(
        groups.items(),
        key=lambda kv: (sum(s.distinctStates for s in kv[1]),
                        sum(len(s.samples) for s in kv[1]), len(kv[0])),
    )
    cells, merged = best
    chosen = {id(s) for s in merged}
    out: list[SampleSet] = []
    for s in suppliers:
        if s.samples and id(s) not in chosen:
            note = (
                f"not merged into the mined set: its cells "
                f"({', '.join(s.cells) or 'none'}) differ from the mined "
                f"vocabulary ({', '.join(sorted(cells)) or 'none'}), and the "
                f"miner intersects sample keys, so merging would delete every "
                f"relation either set supports")
            out.append(replace(s, notes=f"{s.notes}; {note}" if s.notes else note))
        else:
            out.append(s)
    return SampleProvenance(
        samples=tuple(sample for s in merged for sample in s.samples),
        ordered=all(s.ordered for s in merged),
        suppliers=tuple(out),
    )


def derivation_supply(
    repo: Path,
    output_dir: Path,
    sources: list[tuple[str, str]],
    *,
    scope: Mapping | None = None,
    visualizations: Mapping | None = None,
    fork_delta: Mapping | None = None,
    rpc_url: str = "",
    blocks: Sequence[int] = (),
    tx_hashes: Sequence[str] = (),
    skip_tools: bool = False,
) -> tuple[SampleProvenance, dict[str, list[str]], list[dict], frozenset[str]]:
    """Everything ``derive_invariants`` needs to actually run its miner.

    Returns ``(samples, writes_by_function, seeds, changed_surface)``.

    This exists because the miner was wired to nothing. ``cli._cmd_derive_invariants``
    and the MCP ``derive_invariants`` tool both called ``run_invariant_derivation``
    WITHOUT ``state_samples=`` and without ``writes_by_function=``, so in a real
    pipeline run the dynamic miner never saw a state, the octagon never had a
    pack to relate, and Houdini refused to run for want of transitions —
    ``_seeded_invariants`` could only ever emit descriptive candidates. Adding a
    new sample source without this is adding a supplier to a pipe that is not
    connected. Assembling the supply in one place is also what keeps the two
    entrypoints from disagreeing about which suppliers exist. (#3353, #3354, #3361)
    """
    from audit_core.phases.p3_automated_triage.taint import state_writes_by_function
    from audit_core.phases.p3_automated_triage.taint_constraints import (
        precondition_seeds,
    )

    supply = gather_state_samples(
        repo, output_dir, scope=scope, visualizations=visualizations,
        blocks=[int(b) for b in blocks], tx_hashes=[str(t) for t in tx_hashes],
        rpc_url=rpc_url, skip_tools=skip_tools,
    )
    changed = changed_surface_cells(fork_delta)
    # The taint-derived preconditions travel the `seeds=` channel — the one for
    # invariants another pass established — so they are discharged and filtered
    # like every other candidate rather than surfacing as bare findings. (#3361)
    seeds = prioritise_over_changed_surface(precondition_seeds(sources), changed)
    return supply, state_writes_by_function(sources), seeds, changed


def _first_scope_address(scope: Mapping | None) -> str:
    """The first deployed address ``scope.json`` binds, or ``""``.

    Same source ``fork_testing`` binds its fork targets from, so the two lanes
    cannot end up sampling and forking different deployments.
    """
    for chain in (scope or {}).get("chains") or []:
        if not isinstance(chain, Mapping):
            continue
        addresses = chain.get("addresses")
        if not isinstance(addresses, Mapping):
            continue
        for value in addresses.values():
            if _ADDR_RE.match(str(value or "")):
                return str(value)
    return ""
