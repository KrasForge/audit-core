"""Phase 4D — independent-lane convergence over the recorded findings. (#3299)

Phase 4 dispatches its review lanes in parallel over the same source, each with a
different lens and no shared scratchpad. On the Connext NXTP run that produced a
near-perfect severity signal for free:

===================================================  =========  ===============
finding                                              lanes      verdict
===================================================  =========  ===============
``cancel()`` pays relayer fee in receivingAssetId    5 of 7     Critical, PoC
``fulfill()`` pays ``toSend`` 2–3×                   5 of 7     Critical, PoC
``activeTransactionBlocks`` unbounded growth         4 of 7     High, PoC
``MIN_TIMEOUT`` expiry ordering                      3 of 7     High
signature scope / domain separation                  3 of 7     Medium
various                                              1 of 7     Low / info
===================================================  =========  ===============

Everything ≥3 lanes survived verification; nothing found by a single lane rose
above Medium. That signal was being discarded — findings were recorded flat and
ranked by each lane's own severity guess.

**Convergence counts distinct lanes, never findings.** One lane recording the
same bug five times is one lane's opinion, and counting rows would manufacture a
convergence of 5 out of a single perspective.

Clustering is by **locus**, not by title text: the lanes describe the same bug in
different words ("pays the relayer fee in the wrong asset" / "cancel refunds
using receivingAssetId on the sending chain" / "asset-id confusion in cancel"),
so any text-similarity key splits them. But locus alone is too coarse in the
other direction — on that same run ``fulfill()`` hosted *two* separate bugs, the
double payout (C-02) and the dangling allowance (M-02), related but separately
fixable and correctly reported as two findings. So a locus group is split again
by **mechanism**: a small curated vocabulary of what-goes-wrong terms, matched
against title/description/hypothesis. "paid twice / double payout" and
"allowance not reset" share no mechanism term and stay apart; five wordings of
the wrong-asset drain all carry ``wrong-asset``.

The inverse reading matters as much as the ranking: a finding one lane rates
Critical that six other lanes walked past has the shape of a false positive, and
is routed to the refutation lane before it consumes PoC effort.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.filelock import artifact_lock
from audit_core.runner import log

PHASE = "4D"

#: Findings within this many lines of each other, in the same file and (when
#: resolvable) the same function, are the same locus. Lanes cite the statement
#: they happened to be reading, so exact-line agreement is not the norm; the
#: window is deliberately narrow enough that two bugs at opposite ends of a long
#: function do not merge on line proximity alone.
LINE_WINDOW = 25

#: Past these a cluster is a clustering failure, not a locus, and is reported as
#: one rather than as a high-confidence convergence score. (#3420)
MAX_CLUSTER_SPAN = 60
MAX_CLUSTER_MECHANISMS = 4

#: Canonical mechanism → the surface forms lanes actually write. Curated, not
#: open-vocabulary: an open bag-of-words drifts back into title matching, which
#: is the thing this must not do. Each key names *what goes wrong*, so two lanes
#: describing one bug converge and two bugs in one function do not.
MECHANISM_VOCAB: dict[str, tuple[str, ...]] = {
    "wrong-asset": (
        "wrong asset", "wrong token", "asset id", "assetid", "asset confusion",
        "receivingasset", "sendingasset", "mismatched asset", "wrong chain",
    ),
    "double-spend": (
        "double", "twice", "two times", "2x", "3x", "duplicate payout",
        "paid again", "re-paid", "repaid twice", "multiple payouts",
    ),
    "dangling-allowance": (
        "allowance", "approval", "approve", "not reset", "residual approval",
        "leftover approval", "infinite approval",
    ),
    "reentrancy": (
        "reentran", "callback", "re-enter", "cei", "checks-effects",
    ),
    "unbounded-growth": (
        "unbounded", "grows without", "never pruned", "array growth",
        "gas limit", "out of gas", "dos", "griefing",
    ),
    "access-control": (
        # NOT a bare "permission": even on a word boundary it matches
        # "permissionless", which is the word for the ABSENCE of access
        # control, and it fired on the finding that says a function has none.
        # (#3611)
        "access control", "missing check", "unauthorized", "unauthorised",
        "permission check", "permissioned", "only owner", "onlyowner",
        "role", "privilege",
    ),
    "rounding": (
        "rounding", "precision", "truncat", "dust", "off by one", "off-by-one",
        "integer division",
    ),
    "oracle": (
        "oracle", "price feed", "stale price", "twap", "spot price",
        "manipulat",
    ),
    "replay": (
        "replay", "nonce", "signature scope", "domain separator", "not bound",
        "malleab", "cross-chain replay",
    ),
    "timing": (
        "expiry", "deadline", "timeout", "timestamp", "ordering", "sequence",
        "front-run", "frontrun", "sandwich",
    ),
    "initialisation": (
        "uninitialized", "uninitialised", "initializer", "not initialized",
        "constructor",
    ),
    "storage-layout": (
        # NOT a bare "gap": it is an ordinary English word, and it matched "the
        # gap and who loses" in a fee narrative. A storage gap is spelled. (#3611)
        "storage layout", "slot collision", "storage collision", "storage gap",
        "__gap", "delegatecall",
    ),
    "accounting": (
        "accounting", "balance", "ledger", "supply", "solvency", "underflow",
        "overflow", "insolvent",
    ),
}

#: Severities that a *single* lane is not enough to promote on.
_HIGH_SEVERITIES = frozenset({"critical", "high"})

_SEVERITY_ORDER = {
    "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
    "informational": 4, "": 5,
}


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── pure core ───────────────────────────────────────────────────────────


_INTRAWORD_HYPHEN = re.compile(r"(?<=\w)-(?=\w)")


def _normalise(text: str) -> str:
    """Lowercase and fold intra-word hyphens.

    "Re-entrancy" is how audit reports usually spell it and "reentrancy" is how
    code does; without folding, two lanes describing the same bug — or a labelled
    bug and the finding that caught it — miss each other on spelling alone. Both
    the text and the vocabulary are folded, so a hyphenated vocabulary form
    ("off-by-one", "front-run") still matches.
    """
    return _INTRAWORD_HYPHEN.sub("", text.lower())


#: How much of a finding's prose is signature material. `description` is the
#: lane's full multi-thousand-word narrative, and over 3,600 characters of DeFi
#: writing the union of matched terms grows without bound: 26 of 41 clusters
#: exceeded `MAX_CLUSTER_MECHANISMS`. A 3,600-character blob is not a
#: signature. (#3611)
MECHANISM_SCORE_CHARS = 400


def _term_re(form: str) -> re.Pattern[str]:
    """A word-boundary matcher for one vocabulary form. Cached. (#3611)"""
    cached = _TERM_RE_CACHE.get(form)
    if cached is None:
        norm = _normalise(form)
        # Leading boundary always; trailing boundary only for a form that ends
        # in a word character, so a deliberate stem ("reentran", "truncat",
        # "manipulat") still matches its inflections.
        lead = r"\b" if norm[:1].isalnum() or norm[:1] == "_" else ""
        cached = re.compile(lead + re.escape(norm))
        _TERM_RE_CACHE[form] = cached
    return cached


_TERM_RE_CACHE: dict[str, re.Pattern[str]] = {}


def mechanism_signature(*texts: str) -> frozenset[str]:
    """Canonical mechanism terms present in ``texts``.

    Pure. An empty signature means "no mechanism term recognised", which is
    treated as *compatible with anything* downstream — the honest default, since
    an unrecognised wording is not evidence that two findings differ.

    Matching is on a WORD BOUNDARY and over a bounded field. Bare substring
    matching over the whole narrative made the axis noise, and because
    `_Cluster.accepts` REQUIRES a non-empty intersection when both sides are
    non-empty, the noise decided merges: `cei` matched "re**cei**ves",
    `sequence` matched "con**sequence**", `gap` matched "the gap and who loses",
    `permission` matched "**permission**less" — the word for the ABSENCE of
    access control. Two write-ups of the same bug, at the same file, line and
    function, got disjoint signatures and were emitted as two clusters. (#3611)
    """
    blob = _normalise(" ".join(t[:MECHANISM_SCORE_CHARS] for t in texts if t))
    if not blob:
        return frozenset()
    found = {
        mech
        for mech, forms in MECHANISM_VOCAB.items()
        if any(_term_re(form).search(blob) for form in forms)
    }
    return frozenset(found)


def _norm_file(path: str) -> str:
    """Normalise a finding's file for locus comparison.

    Lanes cite the same file with different prefixes (``contracts/X.sol`` vs
    ``./contracts/X.sol`` vs an absolute path), so compare on the tail.
    """
    p = str(path or "").replace("\\", "/").lstrip("./")
    return p.rsplit("/", 2)[-1] if p else ""


def _as_int(v: object) -> int:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return 0


def _sev_key(sev: str) -> int:
    return _SEVERITY_ORDER.get(str(sev or "").strip().lower(), 5)


@dataclass(frozen=True, slots=True)
class _Row:
    """One recorded finding, reduced to what clustering needs."""

    id: str
    lane: str
    severity: str
    title: str
    file: str
    line: int
    mechanisms: frozenset[str]


@dataclass  # mutable builder: grown one row at a time in `cluster_findings`
class _Cluster:
    file: str
    #: The line the cluster was seeded at. Proximity is measured against THIS,
    #: not against whichever member happens to be nearest: comparing against any
    #: member let a cluster walk a whole file in `LINE_WINDOW` steps, and one
    #: cluster on a 151-line contract ended up spanning lines 34 to 146 — 75% of
    #: the file, 31 findings, 12 distinct mechanisms — reported as a single
    #: 7-way convergence. A span that large is not a locus. (#3420)
    anchor: int = 0
    rows: list[_Row] = field(default_factory=list)
    mechanisms: frozenset[str] = frozenset()

    def accepts(self, row: _Row, *, function_of: dict[str, str] | None) -> bool:
        """Whether ``row`` is the same bug as this cluster.

        Same file, plus either the same resolved function or a line within
        :data:`LINE_WINDOW` of the cluster's **anchor** — and a *compatible*
        mechanism. Two findings in one function whose mechanisms are both
        recognised and disjoint are two bugs (the ``fulfill()`` double-payout /
        dangling-allowance pair), and must not merge.

        A review phase is one where several lanes are *expected* to read the
        same functions for different reasons, so sharing an address is not
        corroboration: two lanes reading ``settleAuction`` for reentrancy and
        for bond economics are two independent findings. Mechanism agreement is
        therefore required whenever it can be established, and mere line
        proximity is not enough for a row whose mechanism is unrecognised.
        (#3420)
        """
        if row.file != self.file:
            return False
        near = abs(row.line - self.anchor) <= LINE_WINDOW
        same_fn = False
        if function_of is not None:
            fn = function_of.get(row.id, "")
            same_fn = bool(fn) and any(
                function_of.get(r.id, "") == fn for r in self.rows
            )
        if not (near or same_fn):
            return False
        if self.mechanisms and row.mechanisms:
            return bool(self.mechanisms & row.mechanisms)
        # One side carries no recognised mechanism. An unrecognised wording is
        # not evidence that two findings *differ*, but it is not evidence they
        # agree either — so the stronger locus signal is required. Merging on
        # line proximity alone is what let mechanism-less rows chain a cluster
        # across a file and accumulate twelve mechanisms.
        return same_fn

    def add(self, row: _Row) -> None:
        if not self.rows:
            self.anchor = row.line
        self.rows.append(row)
        self.mechanisms = self.mechanisms | row.mechanisms


def _row_of(entry: dict) -> _Row:
    return _Row(
        id=str(entry.get("id") or ""),
        lane=str(entry.get("lane") or "").strip(),
        severity=str(entry.get("severity") or ""),
        title=str(entry.get("title") or ""),
        file=_norm_file(str(entry.get("file") or "")),
        line=_as_int(entry.get("line")),
        mechanisms=mechanism_signature(
            str(entry.get("title") or ""),
            str(entry.get("description") or ""),
            str(entry.get("hypothesis") or ""),
        ),
    )


def independent_discoveries(findings: list[dict]) -> int:
    """Count evidenced discovery groups, joining shared briefs and lane origins.

    A lane label identifies a role, not an independent investigation. Missing
    discovery provenance contributes no corroboration. A shared brief or
    discovery id connects records even when their lane labels differ.
    """
    groups: list[set[str]] = []
    for row in findings:
        discovery = str(row.get("discoveryId") or "").strip()
        lane = str(row.get("lane") or "").strip()
        if not discovery or not lane:
            continue
        keys = {"discovery:" + discovery, "lane:" + lane}
        brief = str(row.get("briefId") or "").strip()
        if brief:
            keys.add("brief:" + brief)
        joined = [group for group in groups if keys & group]
        for group in joined:
            keys.update(group)
            groups.remove(group)
        groups.append(keys)
    return len(groups)


def cluster_findings(
    findings: list[dict],
    *,
    function_of: dict[str, str] | None = None,
) -> list[dict]:
    """Cluster recorded findings by locus-and-mechanism. Pure.

    ``function_of`` maps finding id → enclosing function name when the caller
    could resolve it from source; without it, locus falls back to file plus line
    neighbourhood. Returns one dict per cluster, ranked by convergence (distinct
    lanes) then severity.
    """
    rows = [_row_of(f) for f in findings if isinstance(f, dict)]
    # Group deterministically: file, then line, then id — so the same input
    # always yields the same clusters and the same representative.
    rows.sort(key=lambda r: (r.file, r.line, r.id))

    clusters: list[_Cluster] = []
    for row in rows:
        for c in clusters:
            if c.accepts(row, function_of=function_of):
                c.add(row)
                break
        else:
            new = _Cluster(file=row.file)
            new.add(row)
            clusters.append(new)

    out: list[dict] = []
    for i, c in enumerate(
        sorted(
            clusters,
            key=lambda c: (
                -len({r.lane for r in c.rows if r.lane}),
                min(_sev_key(r.severity) for r in c.rows),
                c.file,
                min(r.line for r in c.rows),
            ),
        ),
        start=1,
    ):
        lanes = sorted({r.lane for r in c.rows if r.lane})
        top = min(c.rows, key=lambda r: (_sev_key(r.severity), r.line))
        members = [f for f in findings if isinstance(f, dict)
                   and str(f.get("id") or "") in {r.id for r in c.rows}]
        independent = independent_discoveries(members)
        singleton_high = independent <= 1 and _sev_key(top.severity) <= 1
        span = max(r.line for r in c.rows) - min(r.line for r in c.rows)
        # A cluster wide enough, or mixed enough, to be a clustering failure
        # rather than a locus. Twelve mechanisms in one bucket is itself proof
        # the bucket is wrong, and reporting that as a high-confidence
        # convergence score is worse than reporting nothing. (#3420)
        degenerate = (
            span > MAX_CLUSTER_SPAN or len(c.mechanisms) > MAX_CLUSTER_MECHANISMS
        )
        out.append({
            "clusterId": f"LC-{i:03d}",
            "file": c.file,
            "lineSpan": [min(r.line for r in c.rows), max(r.line for r in c.rows)],
            "function": (
                (function_of or {}).get(top.id, "") if function_of else ""
            ),
            "findingIds": [r.id for r in c.rows],
            "foundByLanes": lanes,
            # Distinct lanes, not rows — one lane recording a bug five times is
            # one perspective, not five.
            "convergence": len(lanes),
            "independentConvergence": independent,
            "independenceVerified": independent >= 2,
            "representative": top.id,
            "title": top.title,
            "topSeverity": top.severity,
            "mechanisms": sorted(c.mechanisms),
            "refutationRecommended": singleton_high,
            # Lanes PER MECHANISM, not per cluster. `convergence` counts lanes
            # that reached the same locus, and several lanes reading one
            # function for different reasons are not corroborating each other —
            # so a finding whose own mechanism only one lane reached must stay
            # visible even when it shares a cluster with a well-corroborated
            # one. (#3420)
            "mechanismConvergence": {
                mech: sorted({
                    r.lane for r in c.rows if r.lane and mech in r.mechanisms
                })
                for mech in sorted(c.mechanisms)
            },
            "degenerate": degenerate,
            "reason": (
                "fewer than two independent discoveries are evidenced. "
                "Refute before spending PoC effort"
                if singleton_high
                else f"{len(lanes)} lane(s) reached this locus; "
                     f"{independent} independent discovery group(s) evidenced"
            ),
        })
    return out


def _single_lane_high_findings(
    findings: list[dict], clusters: list[dict],
) -> list[dict]:
    """Every High/Critical finding only one lane reached, by mechanism. (#3420)

    The rule this feeds exists so a High found by one lane gets adversarially
    checked before it costs PoC effort or reaches a client. Deriving it per
    *cluster* meant that once findings collapsed into a handful of whole-file
    buckets, nothing was ever single-lane and the queue came back empty — a
    silent false negative in a safety check, failing in the direction that
    produces over-confident findings. On the run that surfaced this, dispatching
    the refutation lane by hand over the four genuine single-lane High/Criticals
    refuted one outright and downgraded two.

    An empty mechanism signature is read the SAME way on both sides. It is what
    let a row into the cluster — `_Cluster.accepts` treats an unrecognised
    wording as compatible with anything and admits it on the stronger locus
    signal, the same resolved function — so counting that same emptiness as
    dissent when the queue is built is the framework contradicting itself. It
    did: on a run with a five-lane cluster at one function, four of the five
    lanes wrote wording the curated vocabulary does not carry, every one of them
    landed in `mechanismConvergence` under no mechanism at all, and the one lane
    whose prose happened to contain a vocabulary term was queued as the lane
    "every other lane walked past" — beside a cluster the same file stamped
    `refutationRecommended: false` with `convergence: 5`. A vocabulary miss on
    another lane's write-up is not evidence that lane was absent. Lanes carrying
    a recognised but DISJOINT mechanism still do not count: those are the two
    separately-fixable bugs in one function that #3420 exists to keep apart.
    (#3756)
    """
    by_id = {
        str(f.get("id") or ""): f for f in findings if isinstance(f, dict)
    }
    cluster_of = {
        fid: c for c in clusters for fid in (c.get("findingIds") or [])
    }
    # Per cluster, the lanes standing at the locus whose wording carried no
    # recognised mechanism — present, but attributable to no mechanism bucket.
    mechanism_less_lanes: dict[str, set[str]] = {}
    for c in clusters:
        member_rows = (
            _row_of(by_id[m])
            for m in (c.get("findingIds") or [])
            if m in by_id
        )
        mechanism_less_lanes[str(c.get("clusterId") or "")] = {
            r.lane for r in member_rows if r.lane and not r.mechanisms
        }
    out: list[dict] = []
    for fid, finding in by_id.items():
        if not fid or _sev_key(str(finding.get("severity") or "")) > 1:
            continue
        row = _row_of(finding)
        cluster = cluster_of.get(fid, {})
        per_mech = cluster.get("mechanismConvergence") or {}
        # The lanes that reached THIS finding's mechanism. With no recognised
        # mechanism, fall back to the cluster's lanes: an unreadable wording is
        # not a reason to skip the check, and the cluster is the best locus
        # evidence available.
        lanes: set[str] = set()
        for mech in row.mechanisms:
            lanes |= set(per_mech.get(mech) or [])
        if not row.mechanisms:
            lanes = set(cluster.get("foundByLanes") or [])
        else:
            # …plus the lanes at this locus whose mechanism could not be read.
            # They are in the cluster only because they share the resolved
            # function, so they demonstrably read this code. (#3756)
            lanes |= mechanism_less_lanes.get(
                str(cluster.get("clusterId") or ""), set(),
            )
        if row.lane:
            lanes.add(row.lane)
        corroborating = [f for f in findings if isinstance(f, dict)
                         and f.get("id") in cluster.get("findingIds", [])
                         and f.get("lane") in lanes]
        if independent_discoveries(corroborating) > 1:
            continue
        out.append({
            "findingId": fid,
            "clusterId": cluster.get("clusterId", ""),
            "file": row.file,
            "line": row.line,
            "lane": row.lane,
            "severity": str(finding.get("severity") or ""),
            "title": row.title,
            "mechanisms": sorted(row.mechanisms),
            "reason": (
                f"fewer than two independent discoveries are evidenced among "
                f"{sorted(lanes) or ['no lane']} for this "
                f"{'mechanism' if row.mechanisms else 'locus'}, and it is rated "
                f"{finding.get('severity')}. Refute before spending PoC effort "
                f"or putting it in front of a client"
            ),
        })
    return sorted(out, key=lambda e: (e["file"], e["line"], e["findingId"]))


def build_convergence(
    findings: list[dict],
    *,
    function_of: dict[str, str] | None = None,
    lanes_dispatched: int = 0,
) -> dict:
    """The full ``lane-convergence.json`` payload. Pure.

    ``lanes_dispatched`` is how many lanes actually ran; without it the
    denominator of "5 of 7" is unknown and the artifact says so rather than
    implying agreement it cannot measure.
    """
    clusters = cluster_findings(findings, function_of=function_of)
    lanes_seen = sorted({
        str(f.get("lane") or "").strip()
        for f in findings
        if isinstance(f, dict) and str(f.get("lane") or "").strip()
    })
    denominator = lanes_dispatched or len(lanes_seen)

    queue = [
        {
            "rank": i,
            "clusterId": c["clusterId"],
            "findingIds": c["findingIds"],
            "convergence": c["independentConvergence"],
            "laneAgreement": c["convergence"],
            "severity": c["topSeverity"],
            "title": c["title"],
            "action": (
                "refute" if c["refutationRecommended"]
                else "promote" if c["independentConvergence"] >= 2
                else "review"
            ),
        }
        for i, c in enumerate(clusters, start=1)
    ]
    # Per finding, by mechanism — not per cluster. See
    # `_single_lane_high_findings` for why the cluster-level derivation was a
    # silent false negative. Cluster-level singletons are kept alongside, so a
    # consumer that reads `clusterId` still resolves. (#3420)
    refutation_queue = _single_lane_high_findings(findings, clusters)
    degenerate = [c for c in clusters if c.get("degenerate")]

    # Convergence is only a signal when the lanes were independent. One lane, or
    # findings recorded with no lane attribution, cannot agree with anything, and
    # saying "convergence 1" without that caveat reads as a verdict rather than
    # as an absent measurement.
    independent = independent_discoveries(findings) >= 2
    unattributed = sum(
        1 for f in findings
        if isinstance(f, dict) and not str(f.get("lane") or "").strip()
    )
    notes: list[str] = []
    if degenerate:
        notes.append(
            f"{len(degenerate)} cluster(s) span more than {MAX_CLUSTER_SPAN} "
            f"lines or mix more than {MAX_CLUSTER_MECHANISMS} mechanisms: "
            + ", ".join(c["clusterId"] for c in degenerate[:5])
            + ". Their convergence score is a clustering artefact, not "
            "agreement between lanes, and must not be read as corroboration"
        )
    if not independent:
        notes.append(
            f"{len(lanes_seen)} lane(s) attributed, but fewer than two independent "
            "discoveries evidenced. Supply discoveryId and any shared briefId; "
            "convergence is not a signal without independent corroboration"
        )
    if unattributed:
        notes.append(
            f"{unattributed} finding(s) carry no lane, so they can neither "
            "converge nor be counted as a dissenting lane"
        )

    return {
        "clusters": clusters,
        "queue": queue,
        "refutationQueue": refutation_queue,
        "summary": {
            "findings": len([f for f in findings if isinstance(f, dict)]),
            "clusters": len(clusters),
            "lanes": lanes_seen,
            "lanesDispatched": denominator,
            "maxConvergence": max((c["convergence"] for c in clusters), default=0),
            "converged": sum(1 for c in clusters if c["independentConvergence"] >= 3),
            "singletonHighSeverity": len(refutation_queue),
            "degenerateClusters": len(degenerate),
            "unattributedFindings": unattributed,
            "independentLanes": independent,
            "notes": notes,
        },
    }


# ── source-locus resolution (imperative shell) ──────────────────────────

_FUNC_DECL = re.compile(r"\bfunction\s+(\w+)\s*\(")


def _source_path(repo: Path, rel: str) -> Path | None:
    """The file under ``repo`` that a finding's recorded path names, or None.

    Tries the recorded path first, then progressively drops leading segments —
    most specific suffix wins, and only a path that actually exists is accepted.

    Clustering already tolerates prefix variance: `_norm_file` compares on the
    tail precisely because lanes cite one file as ``X.sol`` / ``contracts/X.sol``
    / ``./contracts/X.sol``. Resolution did NOT, and joined the recorded string
    straight onto the repo root, so a lane whose path repeated the repo's own
    leaf (``contracts/contracts/X.sol`` against a repo rooted AT ``contracts/``)
    silently resolved to no function at all.

    That miss is not neutral. `_Cluster.accepts` requires the stronger locus
    signal — the same resolved function — from a row whose mechanism wording it
    could not recognise, so an unresolved function on the row that happens to
    SEED a cluster locks every mechanism-less row out of it. On the TCG-VAULT
    run four lanes at one byte-identical file+line+function were emitted as a
    3-way cluster plus a singleton, and the singleton carried "every other lane
    walked past the same code" while three other lanes stood at that line. A
    path-spelling difference must not be able to say that. (#3689)
    """
    parts = [
        p for p in rel.replace("\\", "/").split("/")
        if p and p not in (".", "..")
    ]
    for i in range(len(parts)):
        candidate = repo.joinpath(*parts[i:])
        if candidate.is_file():
            return candidate
    return None


def resolve_functions(repo: Path | None, findings: list[dict]) -> dict[str, str]:
    """Map finding id → enclosing function name, read from the target source.

    Best-effort: an absent repo, an unreadable file or a line past EOF simply
    leaves that finding out of the map, and clustering falls back to line
    neighbourhood. Never raises — a source-resolution miss must not lose a lane's
    convergence signal.
    """
    if repo is None:
        return {}
    cache: dict[str, list[tuple[int, str]]] = {}
    out: dict[str, str] = {}
    for f in findings:
        if not isinstance(f, dict):
            continue
        rel = str(f.get("file") or "").replace("\\", "/")
        line = _as_int(f.get("line"))
        if not rel or line <= 0:
            continue
        if rel not in cache:
            path = _source_path(repo, rel)
            decls: list[tuple[int, str]] = []
            if path is not None:
                try:
                    text = path.read_text(errors="replace")
                except OSError:
                    text = ""
                for i, src_line in enumerate(text.splitlines(), start=1):
                    m = _FUNC_DECL.search(src_line)
                    if m:
                        decls.append((i, m.group(1)))
            cache[rel] = decls
        decls = cache[rel]
        # The last declaration at or before the cited line.
        name = ""
        for decl_line, decl_name in decls:
            if decl_line <= line:
                name = decl_name
            else:
                break
        if name:
            out[str(f.get("id") or "")] = name
    return out


def run_lane_convergence(
    output_dir: Path,
    *,
    repo: Path | None = None,
    lanes_dispatched: int = 0,
    annotate: bool = True,
) -> dict:
    """Score the recorded Phase-4 findings by independent-lane convergence.

    Reads ``findings.json``, writes ``lane-convergence.json``, and (unless
    ``annotate`` is False) back-annotates each finding row with ``convergence`` /
    ``foundByLanes`` / ``clusterId`` so downstream consumers — the p6 promotion
    order, the p7 severity prior — see it without re-deriving the clustering.
    """
    findings_path = output_dir / "findings.json"
    raw: dict = {}
    if findings_path.is_file():
        try:
            loaded = json.loads(findings_path.read_text(errors="replace"))
            raw = loaded if isinstance(loaded, dict) else {}
        except (OSError, ValueError):
            raw = {}
    rows = raw.get("findings")
    findings = [f for f in rows if isinstance(f, dict)] if isinstance(rows, list) else []

    result = build_convergence(
        findings,
        function_of=resolve_functions(repo, findings),
        lanes_dispatched=lanes_dispatched,
    )
    _log(
        f"{result['summary']['findings']} finding(s) in "
        f"{result['summary']['clusters']} cluster(s); "
        f"max convergence {result['summary']['maxConvergence']}, "
        f"{result['summary']['singletonHighSeverity']} routed to refutation"
    )

    if annotate and findings:
        _annotate_findings(findings_path, result)

    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(
        output_dir / "lane-convergence.json", json.dumps(result, indent=2) + "\n",
    )
    return result


def _annotate_findings(findings_path: Path, result: dict) -> None:
    """Write ``convergence`` / ``foundByLanes`` / ``clusterId`` onto each row.

    Re-reads under the same lock the recorders use: a lane still writing when
    this runs would otherwise be clobbered by an annotation computed from a
    stale snapshot. Annotation is additive — every other key on the row,
    including the #1292 lineage trail, is preserved. (#3300)
    """
    by_id: dict[str, dict] = {}
    for c in result["clusters"]:
        for fid in c["findingIds"]:
            by_id[fid] = {
                "clusterId": c["clusterId"],
                "convergence": c.get("independentConvergence", 0),
                "laneAgreement": c["convergence"],
                "foundByLanes": c["foundByLanes"],
                "refutationRecommended": c["refutationRecommended"],
                # The producer's own caveat, on the row every downstream reader
                # actually opens. `lane-convergence.json` self-flagged 26 of 41
                # clusters `degenerate` with a correct note, and not one of the
                # 106 finding rows carried the key — so p6 promotion and p7
                # ranking saw `convergence: 5` on a cluster the producer said is
                # a clustering artefact, and the caveat existed only for someone
                # who opens the other file and joins by hand. (#3611)
                "degenerate": bool(c.get("degenerate")),
                # `convergence` is read as independent-lane AGREEMENT. On a
                # degenerate cluster it is co-location, so the number the
                # producer does not stand behind is not published as one.
                **({"convergence": 0} if c.get("degenerate") else {}),
            }
    with artifact_lock(findings_path):
        try:
            raw = json.loads(findings_path.read_text(errors="replace"))
        except (OSError, ValueError):
            return
        if not isinstance(raw, dict) or not isinstance(raw.get("findings"), list):
            return
        rows = [
            {**r, **by_id[str(r.get("id") or "")]}
            if isinstance(r, dict) and str(r.get("id") or "") in by_id
            else r
            for r in raw["findings"]
        ]
        atomic_write_text(
            findings_path, json.dumps({**raw, "findings": rows}, indent=2) + "\n",
        )
