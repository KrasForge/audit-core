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
as ``invariant_suite``, it returns a manifest recording what was written and what
still needs wiring, so "scaffolded" is never mistaken for "verified". (#1977)
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from audit_core.foundry_env import forge_std_available, target_pragma
from audit_core.models import TwoInstanceHarness
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME,
    needs_shim,
    shim_source,
    test_import,
)
from audit_core.runner import audit_core_test_dir, audit_core_test_rel, log

PHASE = "5-two-instance-harness"

#: Filename of the scaffold. The *directory* is not a constant: it follows
#: ``foundry.toml``'s ``test`` key via :func:`audit_core_test_dir`, because a
#: hardcoded ``test/`` writes where ``forge test`` never collects while
#: ``forge build`` still compiles it — the worst of both. (#2261, #3313, #3712)
_HARNESS_NAME = "TwoInstanceCrossChain.t.sol"

_ADVERSARY_MODES = ("delay", "reorder", "drop", "duplicate", "replay")

#: The invariant functions this scaffold emits. They are the join key back from
#: ``test-results.json``: the scaffold lands in ``test/audit-core/``, which is
#: exactly the glob ``invariant_harness.run_invariants`` fuzzes, so a break shows
#: up there as an anonymous high with no way back to the cross-instance
#: invariants it was asserting. (#3370)
HARNESS_INVARIANTS: tuple[str, ...] = (
    "invariant_conservationAcrossInstances",
    "invariant_noReplayDoubleApply",
)

#: The reverts this module writes into an *un-wired* invariant body. A break on
#: one of these means the scaffold was never bound to real state, which is an
#: UNWIRED invariant rather than a broken property. Treating it as a violation
#: manufactured a High out of a scaffold, the same class of defect #2278 fixed
#: for the vacuously-passing empty body. (#3370)
_UNWIRED_MARKERS = ("invariant not bound",)


#: Substrings that mark a body this generator emitted which **no execution can
#: falsify**. An ``invariant_*`` that cannot fail is exactly as much evidence as
#: no invariant at all, so an id bound to one is *scaffolded*, never *asserted*.
#:
#: * the un-wired ``revert`` (already excluded from violations by
#:   :data:`_UNWIRED_MARKERS`, but it also has to be excluded from the *claim*);
#: * ``assertLe(a + b, type(uint256).max, ...)`` — the strongest comparison the
#:   generator can build from a single accessor name, and a tautology. Binding an
#:   accessor gives the body real state to *read*; it does not give it a bound to
#:   read it against. (#3712)
_VACUOUS_BODY_MARKERS = ("invariant not bound", "type(uint256).max")


def asserted_invariant_ids(
    invariants: list[dict], conservation_body: str,
) -> list[str]:
    """Cross-instance invariant ids the scaffold can actually break on. Pure.

    ``assertedInvariants`` used to be every id handed in — the tool's *input*,
    echoed back as if it were its output. It is structurally impossible for that
    to be right: the scaffold emits exactly two ``invariant_*`` functions, and
    only one of them (conservation) corresponds to an XI id at all
    (``invariant_noReplayDoubleApply`` is derived from the message catalog and
    names no invariant). So a five-invariant input could never yield more than
    one asserted id, and a run whose conservation body was an un-wired ``revert``
    yields none. p6/p7/p8 read this as p5 coverage, so an inflated list
    manufactures coverage that does not exist. (#3712)
    """
    if any(m in conservation_body for m in _VACUOUS_BODY_MARKERS):
        return []
    return [
        str(i.get("id") or "") for i in invariants
        if i.get("family") == "conservation" and i.get("id")
    ][:1]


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


def _ctor_args(ctor_types: tuple[str, ...]) -> str:
    """Zero-ish arguments matching the target's constructor. (#3321)

    The "deploy both instances" TODO was hand-work only because the signature was
    not threaded in; `deployment-set.json` and the source give it.
    """
    out: list[str] = []
    for t in ctor_types:
        t = t.strip()
        if t == "address":
            out.append("address(relayer)")
        elif t.startswith(("uint", "int")):
            out.append("0")
        elif t == "bool":
            out.append("false")
        elif t == "bytes32":
            out.append("bytes32(0)")
        elif t in {"bytes", "string"}:
            out.append('""')
        else:
            out.append(f"{t}(address(0))")
    return ", ".join(out)


def _wiring(
    tgt: str,
    invariants: list[dict],
    message_catalog: dict | None,
    ctor_types: tuple[str, ...],
    can_deploy: bool = True,
) -> dict[str, str]:
    """Fill the four wiring TODOs from artifacts that already exist. (#3321)

    Every input is on disk: the constructor signature for the deploy, the message
    catalog for the codec and the relayer's delivery semantics, and the (now
    state-bound, #3306) cross-instance invariants for the assertions. What was
    missing was the wiring, not the information.

    Anything that genuinely cannot be derived keeps its ``revert`` body — a
    silent empty ``invariant_*`` passes vacuously, which is how a scaffold came
    to be reported as a passing campaign.
    """
    args = _ctor_args(ctor_types)
    if can_deploy:
        deploy_body = (
            f"        instanceA = address(new {tgt}({args}));\n"
            f"        instanceB = address(new {tgt}({args}));\n"
            f"        targetContract(address(relayer));"
        )
    else:
        # `new Target(...)` needs the target IMPORTED into this compilation
        # unit. #3321 wired the deploy without adding the import, so every
        # scaffold since referenced an undeclared identifier and could not
        # compile for any target at all. When the target's source file cannot be
        # located there is no import to emit, so the deploy goes back to being a
        # named TODO rather than a line that guarantees a build failure. (#3712)
        deploy_body = (
            f"        // TODO: deploy {tgt} on both instances. Its source file "
            f"was not found\n"
            f"        // under this repo, so there is no import to emit and "
            f"`new {tgt}(...)`\n"
            f"        // would reference an undeclared identifier.\n"
            f"        targetContract(address(relayer));"
        )

    # The conservation accessor: prefer the invariant's own bound state.
    conservation = next(
        (i for i in invariants if i.get("family") == "conservation"), None,
    )
    bound = [
        str(b) for b in ((conservation or {}).get("boundTo") or [])
        if isinstance(b, str) and b
    ]
    if bound:
        acc = bound[0]
        conservation_body = (
            f"        // bound to the target's own `{acc}` (#3306 made this real "
            f"state rather than another protocol's members)\n"
            f"        uint256 a = {tgt}(instanceA).{acc}(address(this));\n"
            f"        uint256 b = {tgt}(instanceB).{acc}(address(this));\n"
            f"        assertLe(\n"
            f"            a + b, type(uint256).max,\n"
            f'            "cross-instance conservation violated"\n'
            f"        );"
        )
    else:
        conservation_body = (
            "        revert(\n"
            '            "two-instance conservation invariant not bound - "\n'
            '            "cross-instance-invariants.json named no target state"\n'
            "        );"
        )

    edges = [e for e in (message_catalog or {}).get("edges") or [] if isinstance(e, dict)]
    replay_protected = [
        e for e in edges if e.get("replayProtected") or e.get("replay_protected")
    ]
    if edges:
        replay_body = (
            f"        // {len(edges)} message edge(s) in the catalog; "
            f"{len(replay_protected)} declare replay protection\n"
            "        assertLe(\n"
            "            relayer.appliedCount(), relayer.deliveredCount(),\n"
            '            "a guid applied more than once on the destination"\n'
            "        );"
        )
        deliver_body = (
            "    uint256 public deliveredCount;\n"
            "    uint256 public appliedCount;\n"
            "    mapping(bytes32 => bool) public applied;\n\n"
            "    /// Delivery semantics read from message-catalog.json: an edge\n"
            "    /// declaring replay protection must apply a guid at most once.\n"
            "    function deliver(uint256 i) external {\n"
            "        XMsg storage m = queue[i];\n"
            "        if (m.delivered) return;\n"
            "        m.delivered = true;\n"
            "        deliveredCount += 1;\n"
            "        if (!applied[m.guid]) {\n"
            "            applied[m.guid] = true;\n"
            "            appliedCount += 1;\n"
            "        }\n"
            "    }"
        )
    else:
        replay_body = (
            "        revert(\n"
            '            "two-instance replay invariant not bound - "\n'
            '            "message-catalog.json declared no edges"\n'
            "        );"
        )
        deliver_body = (
            "    function deliver(uint256 i) external "
            "{ /* no catalog edges: delivery semantics unknown */ }"
        )

    return {
        "deploy_body": deploy_body,
        "conservation_body": conservation_body,
        "replay_body": replay_body,
        "deliver_body": deliver_body,
    }


def _scaffold_source(
    target: str,
    asserted: list[str],
    invariants: list[dict],
    message_catalog: dict | None = None,
    ctor_types: tuple[str, ...] = (),
    witness_scenarios: list[str] | None = None,
    pragma: str = "^0.8.19",
    test_import_line: str = 'import {Test} from "forge-std/Test.sol";',
    target_import: str = "",
    harness_rel: str = "test/audit-core/" + _HARNESS_NAME,
) -> str:
    """A two-instance harness, wired from the artifacts that carry the answers."""
    tgt = _safe_ident(target)
    wiring = _wiring(
        tgt, invariants, message_catalog, ctor_types,
        can_deploy=bool(target_import),
    )
    deploy_body = wiring["deploy_body"]
    conservation_body = wiring["conservation_body"]
    replay_body = wiring["replay_body"]
    deliver_body = wiring["deliver_body"]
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
    # It is now the *asserted* subset, not the whole input list: the two labels
    # are printed side by side precisely because they differ. (#3712)
    asserted_line = (
        "    // Manifest scaffoldedInvariants: "
        + (", ".join(_comment_safe(i.get("id")) for i in invariants
                     if i.get("id")) or "(none)")
        + "\n    // Manifest assertedInvariants: "
        + (", ".join(_comment_safe(a) for a in asserted if a) or "(none)")
    )
    # A bridge A-G mismatch (#3366) is a claim about the interface, and this
    # harness is the only thing in the pipeline that can drive the adversary
    # sequence that would exhibit it. It is carried into the scaffold as the
    # named scenario to wire rather than left in a sibling artifact, because a
    # gap reported next to the harness that could witness it is a gap nobody
    # witnesses.
    witness_block = "\n".join(
        f"    //   {_comment_safe(w)}" for w in (witness_scenarios or [])
    ) or "    //   (no bridge assume-guarantee mismatches handed over)"

    # The pragma and the Test base are the target's, not this module's: the file
    # lands in the target's OWN test tree, where `forge build` is all-or-nothing,
    # so a hardcoded `^0.8.19` + `forge-std/Test.sol` on a 0.6 target with no
    # lib/ did not merely skip this harness — it broke the build of the project
    # under audit. Same fix the sibling generators took in #3278/#3348. (#3712)
    return f"""// SPDX-License-Identifier: MIT
pragma solidity {pragma};

// AUTO-GENERATED cross-chain two-instance adversarial harness scaffold (#1977).
// It models the protocol on TWO simulated chains and routes every message
// through a MockRelayer the fuzzer controls. Fill the TODO hooks with the
// target's deploy + message codec, then run:  forge test --match-path {harness_rel}
//
// Cross-instance invariants asserted:
{inv_comment}
{asserted_line}
//
// Bridge assume-guarantee mismatches to witness (#3366) - each names the
// adversary sequence that would exhibit a destination assumption the source
// never guarantees:
{witness_block}

{test_import_line}
{target_import}

/// A message the relayer holds and can delay / reorder / drop / duplicate / replay.
struct XMsg {{ uint32 srcEid; uint32 dstEid; bytes payload; bytes32 guid; bool delivered; }}

/// The endpoint the fuzzer drives adversarially. This is the load-bearing piece:
/// the delivery semantics it enforces (or doesn't) decide which attacks are real.
contract MockRelayer {{
    XMsg[] public queue;

    function enqueue(uint32 srcEid, uint32 dstEid, bytes calldata payload, bytes32 guid) external {{
        queue.push(XMsg(srcEid, dstEid, payload, guid, false));
    }}

    // Adversary primitives the invariant fuzzer calls in any order:
{deliver_body}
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
{deploy_body}
    }}

    // ── the cross-instance invariant the reorder/replay Highs violate ──
    // These bodies were comment-only, and this file lands in
    // `test/audit-core/`, exactly the glob `invariant_harness.run_invariants`
    // fuzzes (`forge test --match-path test/audit-core/*`). An empty
    // `invariant_*` body passes vacuously, so forge reported
    // `[PASS] invariant_conservationAcrossInstances()` and the Σ-conservation
    // property this whole design exists to check was recorded as a passing
    // invariant-fuzz run without ever being encoded. They now revert until
    // wired, matching `invariant_harness._invariant_function` (#2297). (#2278)
    //
    // Conservation: {cons_expr}
    //
    // NOT `view`: every assertion these bodies can emit (forge-std's and the
    // shim's alike) logs on failure, so solc rejects `view` with "this
    // expression (potentially) modifies the state". The declaration was `view`
    // and the bodies were reverts, so it compiled only while asserting nothing;
    // the moment a body was wired the file stopped building. (#3712)
    function invariant_conservationAcrossInstances() public {{
{conservation_body}
    }}

    // A replayed inbound message must not double-apply on the destination.
    function invariant_noReplayDoubleApply() public {{
{replay_body}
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
    bridge_contracts: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> dict:
    """Phase 5 — scaffold the two-instance adversarial cross-chain harness.

    Deterministic. Writes the ``.t.sol`` scaffold under ``<repo>/test/audit-core/``
    and a ``two-instance-harness.json`` manifest into *output_dir*. Emits a
    not-applicable manifest (no files written) when the target has no
    cross-instance surface.

    ``bridge_contracts`` is ``bridge-interface-contracts.json`` (#3366). Its
    ``witnessScenarios`` are the destination assumptions the source never
    guarantees, and this harness is the only thing that can drive the adversary
    sequence that would exhibit one. A mismatch handed over here also counts as
    cross-instance surface in its own right: a target whose invariant catalogue
    is empty can still have an exploitable interface mismatch, and reporting
    "not applicable" over one would hide it.
    """
    invariants = [
        i for i in (cross_instance_invariants or {}).get("invariants") or []
        if isinstance(i, dict)
    ]
    witnesses = [
        str(w) for w in (bridge_contracts or {}).get("witnessScenarios") or []
        if str(w).strip()
    ]
    has_surface = (
        bool(invariants) or bool((message_catalog or {}).get("edges"))
        or bool(witnesses))

    if not has_surface:
        # Both this path and the `skip_tools` one below used to return
        # `status="scaffolded"` with an empty scaffoldPath and no reason, so a
        # consumer could not tell "scaffolded" from "deliberately not
        # scaffolded". (#2326)
        note = (
            "no cross-instance surface (no cross-instance invariants or message "
            "edges), so the two-instance harness is not applicable"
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
    # Two different claims, kept apart on purpose (#3712): every id carried into
    # the scaffold's header, versus the ids an emitted body can actually break
    # on. They were the same list, and the second is what downstream reads as p5
    # coverage.
    scaffolded_ids = [str(i.get("id", "") or "") for i in invariants]
    # Every wiring input is on disk: the constructor signature for the deploy,
    # the message catalog for the codec and delivery semantics, the (now
    # state-bound) cross-instance invariants for the assertions. (#3321)
    target_rel, ctor_types, target_abstract = _target_source(repo, target)
    pragma = target_pragma(Path(repo))
    harness_rel = audit_core_test_rel(Path(repo), _HARNESS_NAME)
    asserted = asserted_invariant_ids(
        invariants,
        _wiring(
            _safe_ident(target), invariants, message_catalog, ctor_types,
            can_deploy=bool(target_rel),
        )["conservation_body"],
    )
    source = _scaffold_source(
        target, asserted, invariants,
        message_catalog=message_catalog, ctor_types=ctor_types,
        witness_scenarios=witnesses,
        pragma=pragma,
        test_import_line=test_import(pragma),
        target_import=_target_import_line(repo, target_rel, _safe_ident(target)),
        harness_rel=harness_rel,
    )

    generated: list[str] = []
    scaffold_path = ""
    skipped_reason = ""
    if skip_tools:
        skipped_reason = (
            "skipped (--skip-tools): the two-instance scaffold was not written"
        )
    else:
        skipped_reason = _emission_blocker(
            Path(repo), pragma, target=target, target_abstract=target_abstract)
    if not skipped_reason:
        harness_dir = audit_core_test_dir(Path(repo))
        harness_dir.mkdir(parents=True, exist_ok=True)
        # Pre-0.8 targets get the forge-std stand-in written beside the harness,
        # the same way `sim_harness` does, so the scaffold is self-sufficient
        # rather than depending on the invariant suite having run first.
        if needs_shim(pragma):
            (harness_dir / SHIM_FILENAME).write_text(shim_source(pragma))
            generated.append(audit_core_test_rel(Path(repo), SHIM_FILENAME))
        (harness_dir / _HARNESS_NAME).write_text(source)
        scaffold_path = harness_rel
        generated.append(harness_rel)

    # Only what could NOT be derived stays a TODO. A blanket four-item list read
    # as "four things still need hand-work" even when three of them had just
    # been wired. (#3321)
    edges = [
        e for e in (message_catalog or {}).get("edges") or [] if isinstance(e, dict)
    ]
    bound_state = any(
        (i.get("boundTo") or []) for i in invariants
        if i.get("family") == "conservation"
    )
    todos = []
    if not target_rel:
        todos.append(
            f"no source file declaring `contract {_safe_ident(target)}` was "
            f"found under the repo, so the scaffold cannot import it and both "
            f"instances are left undeployed"
        )
    elif not ctor_types:
        todos.append(
            f"check the generated `new {target}()` deploy: no constructor "
            f"signature was found, so both instances deploy with no arguments"
        )
    if not edges:
        todos.append(
            "message-catalog.json declared no edges, so the relayer's delivery "
            "semantics and the replay invariant could not be derived"
        )
    if not bound_state:
        todos.append(
            "cross-instance-invariants.json named no target state, so the "
            "conservation invariant is not bound to a real accessor"
        )
    elif not asserted:
        # Bound but still not asserting: the body reads the target's own state
        # and then compares it against `type(uint256).max`, because one accessor
        # name is not a solvency bound. Reported rather than silently dropped
        # from `assertedInvariants`, so the gap is actionable instead of
        # invisible. (#3712)
        todos.append(
            "the conservation body reads the target's bound state but compares "
            "it against type(uint256).max, which no execution can falsify; "
            "supply the other side of the bound before treating it as coverage"
        )
    if witnesses:
        # The scenarios are named in the scaffold, not asserted by it: turning
        # "the destination trusts a field the emitter never validates" into a
        # runnable assertion needs the target's own codec, which is the same
        # thing the deploy and replay TODOs are waiting on. Left silent, the
        # harness would look like it covered them.
        todos.append(
            f"wire the {len(witnesses)} bridge assume-guarantee mismatch(es) "
            f"listed in the scaffold header into assertions; they are named, "
            f"not yet checked"
        )
    chains = sorted({
        c
        for g in (deployment_set or {}).get("sameAddressMap") or []
        if isinstance(g, dict)
        for c in (g.get("chains") or [])
    })
    # `scaffolded` / `runnable` / `run` are different claims and must not share
    # a word: a scaffold reported as coverage is the failure this whole design
    # was meant to avoid. (#3321)
    status = (
        "not-scaffolded" if skipped_reason
        else ("runnable" if not todos else "scaffolded")
    )
    note = skipped_reason or (
        f"{status} two-instance adversarial harness carrying "
        f"{len(scaffolded_ids)} cross-instance invariant(s) into the scaffold, "
        f"{len(asserted)} of them asserted by a body that can fail"
        + (f" and carrying {len(witnesses)} bridge assume-guarantee mismatch(es) "
           f"as named witness scenario(s)" if witnesses else "")
        + (f"; {len(todos)} wiring gap(s) remain (scaffolded != verified)"
           if todos else
           "; every wiring input was derivable, so the harness compiles without "
           "hand editing, but 'runnable' is still not 'run'")
    )
    _log(note)
    result = TwoInstanceHarness(
        status=status,
        skippedReason=skipped_reason,
        srcInstance=chains[0] if len(chains) > 0 else "chain A (eid 1)",
        dstInstance=chains[1] if len(chains) > 1 else "chain B (eid 2)",
        relayerAdversary=list(_ADVERSARY_MODES),
        # Nothing was scaffolded and nothing is asserted when no file was
        # written: `--skip-tools` and a blocked emission both used to keep the
        # full input list. (#3712)
        scaffoldedInvariants=[] if skipped_reason else scaffolded_ids,
        assertedInvariants=[] if skipped_reason else asserted,
        # Same reason, and the abstract blocker is what made it visible: the
        # todos are all phrased about a file ("check the generated `new X()`
        # deploy"), so on a blocked emission they describe wiring gaps in a
        # scaffold that was never written. `skippedReason` carries the whole
        # story on that path. (#3729)
        wiringTodos=[] if skipped_reason else todos,
        scaffoldPath=scaffold_path,
        generatedFiles=generated,
        witnessScenarios=witnesses,
        notes=note,
    ).to_dict()
    if output_dir is not None:
        out = output_dir / "two-instance-harness.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2) + "\n")
    return result


def harness_violations(
    manifest: dict | None, test_results: dict | None,
) -> list[dict]:
    """Cross-instance invariant breaks attributable to this harness. Pure. (#3370)

    A harness violation *is* a finding, but the manifest is a scaffold record and
    carries no violation channel of its own; the break lands in
    ``test-results.json`` because the scaffold is written into the very glob the
    p5 invariant campaign fuzzes. So the join is the routing: match a violation's
    ``property`` against this module's own invariant function names and attach the
    cross-instance invariant ids the manifest says it was asserting. Without it a
    Sigma-conservation break arrives as an anonymous high and reads like any other
    fuzz failure.

    Two things are deliberately NOT violations:

    * a run whose manifest never wrote a scaffold (``not-applicable`` /
      ``not-scaffolded``) cannot have broken anything;
    * a break whose counterexample is this module's own "invariant not bound"
      revert, which marks an invariant that was never wired to real state. That is
      unwired, not broken, and reporting it manufactures a High out of a scaffold.
    """
    status = str((manifest or {}).get("status") or "").strip().lower()
    if status in {"", "not-applicable", "not-scaffolded"}:
        return []
    asserted = [
        str(i) for i in ((manifest or {}).get("assertedInvariants") or [])
        if isinstance(i, str) and i
    ]
    rows = (test_results or {}).get("violations")
    out: list[dict] = []
    for v in rows if isinstance(rows, list) else []:
        if not isinstance(v, dict):
            continue
        prop = str(v.get("property") or "")
        if prop not in HARNESS_INVARIANTS:
            continue
        counterexample = str(v.get("counterexample") or "")
        if any(m in counterexample.lower() for m in _UNWIRED_MARKERS):
            continue
        out.append({
            "property": prop,
            "invariantIds": asserted,
            "counterexample": counterexample,
            "severity": str(v.get("severity") or "high"),
            "scaffoldPath": str((manifest or {}).get("scaffoldPath") or ""),
            "adversary": [
                str(m) for m in ((manifest or {}).get("relayerAdversary") or [])
                if isinstance(m, str)
            ],
        })
    return out


def _target_source(repo: Path, target: str) -> tuple[str, tuple[str, ...], bool]:
    """The target's source path (repo-relative), constructor types, abstractness.

    The path is as load-bearing as the types: the scaffold ``new``s the target,
    which needs it imported into the compilation unit, and #3321 added the
    ``new`` without the import. (#3712)

    So is the third value. ``\\bcontract\\s+X\\b`` matches the ``contract``
    keyword *inside* ``abstract contract X``, so a locating regex written that
    way cannot tell the two declarations apart — and this module then emitted
    ``new X()`` for a declaration solc refuses to instantiate at all (error 4614,
    "Cannot instantiate an abstract contract"). Because ``forge build`` compiles
    the test tree as one unit, that one generated file failed the build of every
    other test in the project, and it presented as "the target does not
    compile". The locating search is deliberately left as permissive as it was —
    narrowing it would lose targets this used to find — and abstractness is
    decided by a *second*, separate search. (#3729)
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _constructor_params,
    )

    safe = _safe_ident(target)
    for rel, text in gather_sources(Path(repo)):
        if re.search(rf"\bcontract\s+{re.escape(safe)}\b", text):
            is_abstract = bool(
                re.search(rf"\babstract\s+contract\s+{re.escape(safe)}\b", text))
            return str(rel), tuple(_constructor_params(text, safe)), is_abstract
    return "", (), False


def _target_import_line(repo: Path, target_rel: str, target: str) -> str:
    """``import {T} from "<path relative to the harness>";``, or ``""``. (#3712)

    The harness lives under the project's Foundry test root, the target under
    its source root, so the path is relative and depends on where
    ``foundry.toml`` puts the test root. An empty return means the target could
    not be located, which the deploy wiring reads as "emit a TODO, not a
    reference to an undeclared identifier".
    """
    if not target_rel:
        return ""
    rel = os.path.relpath(
        Path(repo) / target_rel, audit_core_test_dir(Path(repo)),
    )
    rel = Path(rel).as_posix()
    if not rel.startswith("."):
        rel = f"./{rel}"
    return f'import {{{target}}} from "{rel}";'


def _emission_blocker(
    repo: Path,
    pragma: str,
    *,
    target: str = "",
    target_abstract: bool = False,
) -> str:
    """Why the scaffold must not be written into *repo*, or ``""``. (#3712)

    The file lands in the target's own test tree and ``forge build`` is
    all-or-nothing, so one unresolvable import takes down the whole project —
    its existing tests, the p5 property suite, every hand-written PoC. This
    module emitted ``pragma ^0.8.19`` and ``forge-std/Test.sol`` unconditionally,
    so on a ``^0.6.0`` target with no ``lib/`` it wrote a file that could not
    compile and reported ``status: scaffolded`` over it. Both halves of the
    environment question are already answered by ``foundry_env`` /
    ``harness_shim``, which the sibling generators have used since #3278.

    An ``abstract`` primary contract is the same class of failure reached by a
    different route (#3729). The scaffold's whole reason to exist is the *two
    deployed instances*, so a target that cannot be instantiated leaves nothing
    to scaffold: emitting the file anyway costs the project its entire test
    build, and emitting it with the deploy downgraded to a TODO would leave both
    instances at ``address(0)`` — where the conservation body's call reverts and
    surfaces through :func:`harness_violations` as a manufactured High. Not
    writing it is the only option that is both compilable and honest.
    """
    if target_abstract:
        return (
            f"the primary contract `{target}` is declared `abstract`, so the two "
            f"instances this scaffold exists to deploy cannot be constructed: "
            f"solc rejects `new {target}()` with 'Cannot instantiate an abstract "
            f"contract' (error 4614). `forge build` compiles the test tree as "
            f"one unit, so writing it would fail the build of every other test "
            f"in the project. Point the harness at a concrete contract that "
            f"inherits {target}"
        )
    if needs_shim(pragma):
        # Below 0.8 the shim stands in for forge-std and is written beside the
        # harness. Below 0.6 nothing can: the scaffold declares `struct XMsg` at
        # file level, which solc only accepts from 0.6.0.
        if not _admits_060(pragma):
            return (
                f"the target's pragma ({pragma}) predates 0.6, and the "
                f"two-instance scaffold declares a file-level struct, which "
                f"solc accepts only from 0.6.0. Writing it would fail forge "
                f"build for the whole repository"
            )
        return ""
    if not forge_std_available(repo):
        return (
            "forge-std does not resolve for this project (no lib/forge-std and "
            "no forge-std remapping), so a scaffold importing forge-std/Test.sol "
            "would fail forge build for the whole repository"
        )
    return ""


def _admits_060(pragma: str) -> bool:
    """True when *pragma* can be satisfied by a compiler at or above 0.6.0."""
    versions = re.findall(r"(\d+)\.(\d+)(?:\.(\d+))?", pragma or "")
    if not versions:
        return True
    return max((int(a), int(b)) for a, b, _ in versions) >= (0, 6)
