"""Phase 5 — two-instance adversarial cross-chain harness scaffold.

The invariant that mechanically catches the cross-chain reorder / replay Highs
(LEND H-20/H-3/H-21) can only be checked with ≥2 instances and an adversarial
relayer: deploy the protocol on two simulated chains, route messages through a
mock endpoint the fuzzer controls (delay / reorder / drop / duplicate / replay),
and assert the Σ-conservation invariant after every step. A single-instance
Foundry invariant suite structurally cannot express it.

This generates that scaffold to disk — a Foundry ``.t.sol`` under
``test/audit-core/`` modelling two instances + a controllable ``MockRelayer`` and
asserting the cross-instance invariants (#1977) — with the protocol-specific
wiring left as clearly-marked ``TODO`` hooks (the target's deploy + message
codec cannot be inferred deterministically). Following the same on-disk pattern
as ``gen_invariants``, it returns a manifest recording what was written and what
still needs wiring, so "scaffolded" is never mistaken for "verified". (#1977)
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import TwoInstanceHarness
from audit_core.runner import log

PHASE = "5-two-instance-harness"

_HARNESS_REL = "test/audit-core/TwoInstanceCrossChain.t.sol"

_ADVERSARY_MODES = ("delay", "reorder", "drop", "duplicate", "replay")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _safe_ident(name: str) -> str:
    ident = re.sub(r"\W+", "", name or "")
    return ident or "Target"


def _comment_safe(text: object) -> str:
    """Collapse artefact text to one line so a ``//`` comment stays a comment.

    ``expression`` is artefact-supplied free text interpolated straight after
    ``//``. A value containing a line break — ``"Σ_i borrows <= Σ_i collateral\n
    && noReplay"`` — left its second line as bare source outside any comment, so
    the scaffold failed to parse; and because it lands in ``test/audit-core/``
    that also broke the phase's own ``forge test --match-path test/audit-core/*``
    campaign. Mirrors certora ``_cvl_safe`` (#1813), scribble ``_annotation_text``
    (#1831) and sim_harness ``_sanitize_target`` (#1824). (#2344)
    """
    return " ".join(str(text or "").split())


def _scaffold_source(
    target: str,
    asserted: list[str],
    invariants: list[dict],
) -> str:
    """A structurally-valid Foundry two-instance scaffold with wiring TODOs."""
    tgt = _safe_ident(target)
    # Render the conservation assertion from the first conservation invariant,
    # if present, else a generic placeholder.
    conservation = next(
        (i for i in invariants if i.get("family") == "conservation"), None,
    )
    cons_expr = _comment_safe((conservation or {}).get("expression", "")) or (
        "sum of value-bearing quantity across instances within solvency bound"
    )
    inv_comment = "\n".join(
        f"    //   [{_comment_safe(i.get('id'))}] {_comment_safe(i.get('family'))}: "
        f"{_comment_safe(i.get('expression'))}"
        for i in invariants
    ) or "    //   (no cross-instance invariants supplied)"
    # `asserted` (the invariant ids the manifest advertises) read as if it shaped
    # the scaffold but was never used. Emit it, so the file and the manifest
    # cannot disagree about what this harness claims to assert. (#2331)
    asserted_line = (
        "    // Manifest assertedInvariants: "
        + (", ".join(_comment_safe(a) for a in asserted if a) or "(none)")
    )

    return f"""// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

// AUTO-GENERATED cross-chain two-instance adversarial harness scaffold (#1977).
// It models the protocol on TWO simulated chains and routes every message
// through a MockRelayer the fuzzer controls. Fill the TODO hooks with the
// target's deploy + message codec, then run:  forge test --match-path {_HARNESS_REL}
//
// Cross-instance invariants asserted:
{inv_comment}
{asserted_line}

import {{Test}} from "forge-std/Test.sol";

/// A message the relayer holds and can delay / reorder / drop / duplicate / replay.
struct XMsg {{ uint32 srcEid; uint32 dstEid; bytes payload; bytes32 guid; bool delivered; }}

/// The endpoint the fuzzer drives adversarially — this is the load-bearing piece:
/// the delivery semantics it enforces (or doesn't) decide which attacks are real.
contract MockRelayer {{
    XMsg[] public queue;

    function enqueue(uint32 srcEid, uint32 dstEid, bytes calldata payload, bytes32 guid) external {{
        queue.push(XMsg(srcEid, dstEid, payload, guid, false));
    }}

    // Adversary primitives the invariant fuzzer calls in any order:
    function deliver(uint256 i) external {{ /* TODO: dispatch queue[i] to the dst instance handler */ }}
    // `(queue[i], queue[j]) = (queue[j], queue[i])` performs two copies TO
    // storage with no temporary: the first assignment clobbers the source of
    // the second and both entries end up equal, so the queue was never
    // reordered and the reorder attack this harness exists to model could not
    // be exercised. solc warns about exactly this. (#2277)
    function reorder(uint256 i, uint256 j) external {{
        XMsg memory tmp = queue[i];
        queue[i] = queue[j];
        queue[j] = tmp;
    }}
    function drop(uint256 i) external {{ queue[i].delivered = true; /* never dispatched */ }}
    function duplicate(uint256 i) external {{ queue.push(queue[i]); }}
    function replay(uint256 i) external {{ queue[i].delivered = false; /* re-deliver a delivered msg */ }}
}}

contract TwoInstanceCrossChain{tgt}Test is Test {{
    // The same logical protocol deployed on two independent-storage instances.
    address instanceA;   // chain A
    address instanceB;   // chain B
    MockRelayer relayer;

    function setUp() public {{
        relayer = new MockRelayer();
        // TODO: deploy {tgt} as instanceA (eid 1) and instanceB (eid 2), each
        // wired to `relayer` as its endpoint. Storage is per-instance-independent.
        // instanceA = address(new {tgt}(...));
        // instanceB = address(new {tgt}(...));
    }}

    // ── the cross-instance invariant the reorder/replay Highs violate ──
    // These bodies were comment-only, and this file lands in
    // `test/audit-core/` — exactly the glob `invariant_harness.run_invariants`
    // fuzzes (`forge test --match-path test/audit-core/*`). An empty
    // `invariant_*` body passes vacuously, so forge reported
    // `[PASS] invariant_conservationAcrossInstances()` and the Σ-conservation
    // property this whole design exists to check was recorded as a passing
    // invariant-fuzz run without ever being encoded. They now revert until
    // wired, matching `invariant_harness._invariant_function` (#2297). (#2278)
    //
    // Conservation: {cons_expr}
    function invariant_conservationAcrossInstances() public view {{
        // TODO: read the value-bearing quantity from BOTH instances and assert
        // the solvency bound holds after any adversarial delivery ordering.
        // uint256 borrowsA = {tgt}(instanceA).totalBorrows();
        // uint256 borrowsB = {tgt}(instanceB).totalBorrows();
        // uint256 collA    = {tgt}(instanceA).totalCollateral();
        // uint256 collB    = {tgt}(instanceB).totalCollateral();
        // assertLe(borrowsA + borrowsB, collA + collB, "cross-instance insolvency");
        revert(
            "two-instance conservation invariant not implemented - "
            "wire both instances and encode the solvency bound above"
        );
    }}

    // A replayed inbound message must not double-apply on the destination.
    function invariant_noReplayDoubleApply() public view {{
        // TODO: assert a guid can be applied at most once on instanceB.
        revert(
            "two-instance replay invariant not implemented - "
            "assert a guid applies at most once on instanceB"
        );
    }}
}}
"""


def run_two_instance_harness(
    repo: Path,
    *,
    cross_instance_invariants: dict | None = None,
    message_catalog: dict | None = None,
    deployment_set: dict | None = None,
    fingerprint: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 5 — scaffold the two-instance adversarial cross-chain harness.

    Deterministic. Writes the ``.t.sol`` scaffold under ``<repo>/test/audit-core/``
    and a ``two-instance-harness.json`` manifest into *output_dir*. Emits a
    not-applicable manifest (no files written) when the target has no
    cross-instance surface.
    """
    invariants = [
        i for i in (cross_instance_invariants or {}).get("invariants") or []
        if isinstance(i, dict)
    ]
    has_surface = bool(invariants) or bool((message_catalog or {}).get("edges"))

    if not has_surface:
        # Both this path and the `skip_tools` one below used to return
        # `status="scaffolded"` with an empty scaffoldPath and no reason, so a
        # consumer could not tell "scaffolded" from "deliberately not
        # scaffolded". (#2326)
        note = (
            "no cross-instance surface (no cross-instance invariants or message "
            "edges) — two-instance harness not applicable"
        )
        _log(note)
        result = TwoInstanceHarness(
            status="not-applicable", skippedReason=note, notes=note).to_dict()
        if output_dir is not None:
            out = output_dir / "two-instance-harness.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(result, indent=2) + "\n")
        return result

    target = str((fingerprint or {}).get("primaryContract", "")
                 or (fingerprint or {}).get("protocol", "") or "Target")
    asserted = [str(i.get("id", "") or "") for i in invariants]
    source = _scaffold_source(target, asserted, invariants)

    generated: list[str] = []
    scaffold_path = ""
    skipped_reason = ""
    if skip_tools:
        skipped_reason = (
            "skipped (--skip-tools): the two-instance scaffold was not written"
        )
    else:
        harness_file = Path(repo) / _HARNESS_REL
        harness_file.parent.mkdir(parents=True, exist_ok=True)
        harness_file.write_text(source)
        scaffold_path = _HARNESS_REL
        generated = [_HARNESS_REL]

    todos = [
        f"deploy {target} as two independent instances (eid 1 / eid 2) wired to MockRelayer",
        "implement MockRelayer.deliver() to dispatch a queued message to the dst handler",
        "read the value-bearing quantity from both instances in "
        "invariant_conservationAcrossInstances and assert the solvency bound",
        "assert a guid applies at most once on the destination (replay protection)",
    ]
    chains = sorted({
        c
        for g in (deployment_set or {}).get("sameAddressMap") or []
        if isinstance(g, dict)
        for c in (g.get("chains") or [])
    })
    note = skipped_reason or (
        f"scaffolded a two-instance adversarial harness asserting {len(asserted)} "
        f"cross-instance invariant(s); {len(todos)} wiring TODO(s) remain "
        f"(scaffolded != verified)"
    )
    _log(note)
    result = TwoInstanceHarness(
        status="not-scaffolded" if skipped_reason else "scaffolded",
        skippedReason=skipped_reason,
        srcInstance=chains[0] if len(chains) > 0 else "chain A (eid 1)",
        dstInstance=chains[1] if len(chains) > 1 else "chain B (eid 2)",
        relayerAdversary=list(_ADVERSARY_MODES),
        assertedInvariants=asserted,
        scaffoldPath=scaffold_path,
        generatedFiles=generated,
        wiringTodos=todos,
        notes=note,
    ).to_dict()
    if output_dir is not None:
        out = output_dir / "two-instance-harness.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n")
    return result
