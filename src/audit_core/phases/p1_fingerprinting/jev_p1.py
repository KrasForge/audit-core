"""Phase 1 consumers of the typed-decision model (Jev). (#3713)

Every function here runs only when :func:`audit_core.jev.enabled` is true; the
producers call them behind that gate, so a run without ``TYPESAFE_API_KEY``
takes exactly the code path it took before this module existed and writes the
same bytes. Each one follows the consumer pattern of
``docs/jev-integration.md`` §2.8:

* the heuristic runs first, unchanged, and its value is kept beside the answer
  as ``heuristicValue``;
* every question about one state goes in one request, recorded through
  :func:`audit_core.jev.ask` under the artifact field it feeds;
* a low-confidence answer lands as ``unknown`` and changes nothing, because
  "empty is not clean" holds for a model answer as much as for a regex;
* a probability is a ranking signal: it may fill a blank, reorder a queue,
  flag a row, or override a keyword guess when it clears the bar, and never
  drops a row, sets a status, or overrides a measurement.

The question wordings live here (or in :mod:`audit_core.jev_questions` when
another phase shares the answer), so a reviewer reads one file to see what
Phase 1 asks.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from audit_core import jev, jev_questions
from audit_core.jev import Choice, Noul, Score

PHASE = "p1"
FP = "p1_fingerprinting/fingerprint.json"


def _rel(repo: Path, f: Path) -> str:
    try:
        return str(f.relative_to(repo))
    except ValueError:
        return str(f)


def _named(rel: str, entries: Iterable[str]) -> bool:
    return any(e and e in rel for e in entries)


# ── 1.1 source / test / dependency per file (#3801) ─────────────────────────


def reclassify_sol_files(
    repo: Path,
    source_files: list[Path],
    test_files: list[Path],
    dep_files: list[Path],
    *,
    in_scope: list[str],
    out_scope: list[str],
    output_dir: Path | None,
) -> tuple[list[Path], list[Path], list[Path], dict, str]:
    """Move a ``test``-classified file the shared in-scope answer calls target code.

    The path-segment classifier put all 25 contracts of a project that keeps
    its audited code under ``test/`` into ``test_files`` and the fingerprint
    came back empty (#3499). The answer is row 0.2's, asked once and shared with
    p0 under one decision id (:mod:`audit_core.jev_questions`).

    Only the ``test`` bucket is reconsidered: a ``yes`` above the bar moves the
    file to source, a ``no`` leaves the path class standing, and a missing or
    low-confidence answer leaves it standing too but says so in the returned
    limitation, so an excluded file is never silently dropped on a guess.
    Vendored (``lib``/``node_modules``) files are not asked about: they are the
    one class a path decides soundly, and there can be thousands of them.
    A file scope.json names, in either direction, is never reclassified.

    Returns ``(source, test, dep, records, limitation)``.
    """
    asked = [f for f in [*source_files, *test_files]
             if not _named(_rel(repo, f), in_scope) and not _named(_rel(repo, f), out_scope)]
    answers = jev_questions.ask_file_facts(
        repo, [_rel(repo, f) for f in asked], output_dir=output_dir, phase=PHASE)
    records: dict[str, dict] = {}
    promoted: list[Path] = []
    unsure: list[str] = []
    test_set = set(test_files)
    for f in asked:
        rel = _rel(repo, f)
        heuristic = "test" if f in test_set else "source"
        a = answers.get(rel).get("inScope") if rel in answers else None
        if a is not None:
            records[rel] = a.record(heuristicValue=heuristic)
        if heuristic != "test":
            continue
        state = jev.noul_state(a)
        if state == "yes":
            promoted.append(f)
        elif state == "unknown":
            unsure.append(rel)
    keep = set(promoted)
    limitation = ""
    if unsure:
        shown = ", ".join(sorted(unsure)[:8]) + (" …" if len(unsure) > 8 else "")
        limitation = (
            f"{len(unsure)} file(s) the path classifier excluded as tests got no "
            f"confident in-scope answer from the typed model, so they stay "
            f"excluded on the path guess alone: {shown}. Confirm them in "
            f"scope.json inScope")
    return (
        source_files + promoted,
        [f for f in test_files if f not in keep],
        dep_files,
        records,
        limitation,
    )


# ── shared state: the in-scope skeleton ─────────────────────────────────────


def target_skeleton(repo: Path, files: Iterable[Path]) -> str:
    """Every in-scope file's skeleton, comments and strings stripped first.

    The protocol-class questions are about what the code IMPLEMENTS, and a
    comment cannot evidence that: all four signals that put a Cosmos bridge in
    ``governance-timelock`` were comment text (#3311). Bodies are elided, so
    the whole control surface fits the state cap on a mid-size target; over
    the cap the client refuses rather than truncates.
    """
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize_solidity
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode

    parts: list[str] = []
    for f in sorted(files):
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        parts.append(f"// file: {_rel(repo, f)}\n"
                     f"{skeletonize_solidity(strip_noncode(text)).strip()}")
    return "\n\n".join(parts)


# ── 1.2 protocol category, one Noul per bucket (#3806) ──────────────────────

#: What each p1 bucket means, for the question text.
BUCKET_MEANINGS: dict[str, str] = {
    "vault-erc4626": "a tokenised vault that issues shares against deposited assets",
    "lending-cdp": "a lending market or collateralised-debt protocol",
    "amm-dex": "an automated market maker or exchange that swaps tokens",
    "staking-rewards": "a staking protocol that accrues and pays rewards",
    "bridge-messaging": "a cross-chain bridge or messaging protocol",
    "governance-timelock": "on-chain governance (proposals, votes) or a timelock",
    "oracle-adapter": "a price-oracle adapter or aggregator",
    "account-abstraction": "an ERC-4337 smart account, paymaster or related module",
    "hooks-plugins": "a hook or plugin that a host protocol calls back into",
    "upgradeable-modular": "an upgradeable or modular contract system",
}


def _bucket_question(bucket: str) -> Noul:
    meaning = BUCKET_MEANINGS.get(bucket, bucket)
    return Noul(
        f"Is this protocol a {bucket}, i.e. {meaning}? Judge from what the code "
        f"implements and exposes, not from words it happens to use.")


def ask_categories(
    repo: Path, files: list[Path], buckets: list[str], profile: dict, *,
    output_dir: Path | None,
) -> jev.JevResult | None:
    """Every bucket, one request per target. ``None`` when nothing was answered."""
    skeleton = target_skeleton(repo, files)
    if not skeleton:
        return None
    state: dict[str, Any] = {"skeleton": skeleton}
    if profile.get("protocolType"):
        # Row 0.7's answer is an upstream fact, not the answer: the question is
        # still asked of the code. (#3806)
        state["phase0"] = {"protocolType": profile.get("protocolType"),
                           **({"jev": profile["jev"]} if profile.get("jev") else {})}
    qs = {f"bucket.{b}": _bucket_question(b) for b in buckets}
    r = jev.ask(state, qs, output_dir=output_dir, phase=PHASE,
                consumer={k: f"{FP}#category.{k[len('bucket.'):]}" for k in qs})
    return r if r else None


def apply_categories(
    buckets: list[str], heuristic: list[str], heuristic_value: str,
    answers: jev.JevResult,
) -> tuple[list[str], dict]:
    """The bucket list: a confident answer decides, an unsure one keeps the keyword verdict."""
    out: list[str] = []
    recs: dict[str, dict] = {}
    for b in buckets:
        a = answers.get(f"bucket.{b}")
        state = jev.noul_state(a)
        if a is not None:
            recs[b] = a.record()
        if state == "yes" or (state == "unknown" and b in heuristic):
            out.append(b)
    return out, {"buckets": recs, "heuristicValue": heuristic_value}


def resolve_disagreement(
    current: str, heuristic: str, declared: str, expected: str, category: str,
    answers: jev.JevResult,
) -> tuple[str, dict]:
    """Settle ``categoryDisagreement`` when the deciding bucket is answered with confidence.

    Resolved toward p0 when p0's bucket is a confident yes, toward p1 when it is
    a confident no and some other bucket is a confident yes. Anything less keeps
    the disagreement with both values and the decision id beside it: a
    low-confidence answer never picks the more probable side. Returns
    ``(categoryDisagreement, record)``; the record is ``{}`` when there was no
    disagreement to settle.
    """
    if not (current or heuristic) or not expected:
        return current, {}
    a = answers.get(f"bucket.{expected}")
    state = jev.noul_state(a)
    others_yes = [b for b, ans in (answers.answers or {}).items()
                  if b != f"bucket.{expected}" and jev.noul_state(ans) == "yes"]
    rec: dict[str, Any] = {"phase0": declared, "phase1": category,
                           "heuristicValue": heuristic}
    if a is not None:
        rec.update(a.record())
    if state == "yes":
        rec["resolvedTo"] = "phase0"
        return "", rec
    if state == "no" and others_yes:
        rec["resolvedTo"] = "phase1"
        return "", rec
    rec["resolvedTo"] = "unresolved"
    return current, rec
