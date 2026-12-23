"""Phase 5D — posture B + C adapters around the abstract incentive engine.

The engine in :mod:`incentive_simulation` is *purely abstract* (posture A): it
searches the templated class-22 strategies and surfaces candidates as
:class:`IncentiveStrategy` objects, but never touches the real contracts. This
module wraps two further postures around that output *without* rewriting the
search:

* **Posture C — scaffold.** For every surfaced strategy, emit a self-contained,
  runnable Foundry harness (``<output>/p5_dynamic_analysis/sim-harnesses/<id>.t.sol``)
  encoding *that* strategy's economic race — a bank-run redemption race for
  ``first-mover-exit`` (22.4), a ``short -> trigger-liquidation`` race for
  ``reflexive-collateral`` (22.5), a wash-farm race for ``reward-gaming``
  (22.10), and so on. The invariant HOLDS when honest participation is dominant
  and is VIOLATED exactly when the adversarial race reproduces a profit. The
  scaffolds are minimal but compilable-shaped and TODO-marked where
  target-specific wiring is needed (mirrors ``_write_erc_harness``). The emitted
  path is recorded on the strategy as ``harnessPath``.

* **Posture B — gated run + ingest.** *Only* when the toolchain is present
  (``forge`` + ``anvil``, or ``echidna``) the emitted harness is executed against
  the repo and its output parsed: a failed invariant / test means the adversarial
  race reproduces. The result is recorded as
  ``forkValidation ∈ {reproduced, not-reproduced, unknown}``. When the toolchain
  is absent, or the run errors / times out / cannot be parsed, the strategy is
  marked ``forkValidation="unknown"`` with ``degraded=True`` — **never**
  ``reproduced``/``clean`` without evidence. B only *upgrades* the abstract
  candidate with fork evidence; the candidate still stands on its own.

Everything is gated so the full suite runs green in a sandbox that has neither
``forge``/``anvil`` nor ``echidna``.
"""

from __future__ import annotations

import math
import re
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.foundry_env import target_pragma
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME,
    needs_shim,
    shim_source,
    test_import,
)
from audit_core.runner import (
    CRYTIC_COMPILE,
    audit_core_test_dir,
    audit_core_test_rel,
    echidna_compile_flags,
    log,
    run,
    which,
)

PHASE = "incentive-sim"

# ── Posture C — per-strategy economic-race harness bodies ────────────────────
#
# Each body is the Solidity function that encodes the surfaced strategy's race.
# It models the race with the abstract signals the engine already reported
# (TODO-marked for replacement with live target reads) and asserts honest
# dominance, so the harness compiles and, when the surfaced parameters make the
# adversarial move dominant, the assertion fails — i.e. the race reproduces.

_RACE_BODIES: dict[str, str] = {
    "first-mover-exit": """\
    // 22.4. N-actor bank run: reserves deplete in exit order. The first out
    // redeems a full claim while reserves last; everyone waiting shares the
    // shortfall pro-rata. Exiting first beats waiting under partial backing.
    function test_firstMoverExit_bankRun() public {{
        // TODO: read these from the live target instead of the surfaced signals.
        uint256 nActors = {actors};              // TODO: target actor/queue count
        uint256 backingBps = {backing_bps};      // TODO: reserves / total claims
        uint256 reserves = backingBps * nActors; // total redeemable (bps-scaled)
        uint256 proRata = reserves / nActors;                       // honest: wait & share
        uint256 firstOut = reserves < 10000 ? reserves : 10000;     // adversarial: exit first
        // Honest is dominant iff no depositor profits by exiting first.
        assertLe(firstOut, proRata,
            "22.4 first-mover-exit reproduces: under-backed redemption race");
    }}""",
    "reflexive-collateral": """\
    // 22.5. reflexivity / death spiral: a two-step short -> trigger-liquidation
    // strategy on self-referential collateral. Profit requires BOTH steps in
    // order, so a single-step attacker gains nothing.
    function test_reflexiveCollateral_shortThenTrigger() public {{
        // TODO: fork the target, open the short, then trigger the liquidation
        // cascade and read realised PnL instead of the surfaced payoffs.
        uint256 honest = {honest};               // hold / do nothing
        uint256 shortOnly = {honest};            // unrealised, no cascade
        uint256 shortThenTrigger = {adversarial}; // short -> trigger-liquidation
        assertGe(shortOnly, 0,
            "placeholder: the unrealised leg is non-negative by type, so this "
            "claims nothing. It keeps `shortOnly` referenced until the fork "
            "wiring above replaces these three constants with measured PnL");
        // Honest is dominant iff the ordered two-step race yields no excess profit.
        assertLe(shortThenTrigger, honest,
            "22.5 reflexive-collateral reproduces: short -> trigger-liquidation");
    }}""",
    "corruption-budget": """\
    // 22.7. cost-of-corruption < profit-from-corruption: bribe / rent the
    // trusted set iff the cost to do so is below the value it guards.
    function test_corruptionBudget_bribeVsGuarded() public {{
        // TODO: measure the real cost to corrupt the trusted set (bribe
        // operators / DVNs / voters) and the value it guards on the target.
        uint256 honest = {honest};               // abstain
        uint256 corrupt = {adversarial};         // corrupt then extract
        // Honest is dominant iff corrupting the trusted set is not profitable.
        assertLe(corrupt, honest,
            "22.7 corruption-budget reproduces: cost-to-corrupt < value guarded");
    }}""",
    "reward-gaming": """\
    // 22.10. reward / fee gaming without real depth: wash-farm emissions vs
    // earn the honest fee yield.
    function test_rewardGaming_washFarm() public {{
        // TODO: execute a wash-trading / JIT-liquidity farm on the target and
        // read the farmed rewards instead of the surfaced signals.
        uint256 honest = {honest};               // provide real depth
        uint256 washFarm = {adversarial};        // wash-farm emissions
        // Honest is dominant iff wash-farming does not beat real provision.
        assertLe(washFarm, honest,
            "22.10 reward-gaming reproduces: emissions farmable without real depth");
    }}""",
    "tokenomics-solvency": """\
    // 22.11. unsustainable tokenomics / last-cohort insolvency: inflow-funded
    // rewards let the early cohort extract while the last cohort cannot exit.
    function test_tokenomicsSolvency_earlyCohortExtracts() public {{
        // TODO: replace with a radCAD sweep (see radcad_simulation) or an
        // on-fork cohort walk measuring who can actually exit.
        uint256 lateJoin = {honest};             // honest: join late, hold
        uint256 earlyExit = {adversarial};       // early cohort exits first
        // Honest is dominant iff the early cohort cannot extract from the last.
        assertLe(earlyExit, lateJoin,
            "22.11 tokenomics-solvency reproduces: inflow-funded last-cohort insolvency");
    }}""",
    "rational-deviation": """\
    // 22.1. general rational deviation: the mechanism assumed honest is the
    // dominant strategy, but a unilateral deviation strictly beats it. Payoffs
    // come from the small normal-form game the equilibrium solver analysed.
    function test_rationalDeviation_unilateralDeviation() public {{
        // TODO: measure both payoffs on a fork, the honest protocol-prescribed
        // action vs the best unilateral deviation the mechanism assumed away.
        uint256 honest = {honest};               // protocol-prescribed action
        uint256 deviate = {adversarial};         // best unilateral deviation
        // Honest is dominant iff no unilateral deviation strictly beats it.
        assertLe(deviate, honest,
            "22.1 rational-deviation reproduces: unilateral deviation dominates honest");
    }}""",
    "auction-gaming": """\
    // 22.9. auction / mechanism gaming: bid-sniping / last-look or collusive
    // (ring) bidding vs an honest sealed bid. cf. MEV class 5 for the on-chain
    // transaction-ordering variant of the same timing edge.
    function test_auctionGaming_snipeOrCollude() public {{
        // TODO: drive the target auction/settlement. Place an honest sealed bid,
        // then a last-look snipe / collusive ring, and read realised surplus.
        uint256 honest = {honest};               // honest sealed bid
        uint256 gamed = {adversarial};           // snipe / last-look / collude
        // Honest is dominant iff gaming the mechanism does not beat honest bidding.
        assertLe(gamed, honest,
            "22.9 auction-gaming reproduces: sniping/collusion beats honest bidding");
    }}""",
}

_GENERIC_BODY = """\
    // {bug_class}: {title}. Generic economic-race invariant: the adversarial
    // best response must not beat the honest baseline.
    function test_economicRace() public {{
        // TODO: measure both payoffs on a fork of the target instead of using
        // the surfaced (abstract) 5D signals below.
        uint256 honest = {honest};
        uint256 adversarial = {adversarial};
        assertLe(adversarial, honest,
            "{bug_class} {sid} reproduces: adversarial best response beats honest");
    }}"""

#: Where a runnable harness must live for Foundry to compile it. (#2276)
#: Subdirectory under the generated-harness root. (#3313)
_HARNESS_SUBDIR = "sim-harnesses"

#: Revert/skip reason marking a harness whose payoffs still come from the
#: abstract engine rather than the target. (#2275)
_UNWIRED_SENTINEL = "audit-core sim-harness not wired to the target"

#: Injected at the top of every emitted test body. Every race body asserts
#: `assertLe(adversarial, honest)` over compile-time constants copied from the
#: abstract engine — and a strategy is only SURFACED when
#: `adversarial - honest > 0` (`incentive_simulation`: `if delta <= 0: continue`)
#: — so the assertion failed by construction whatever the target, and posture B
#: recorded `forkValidation="reproduced"`: evidence that the exploit reproduces
#: on the target, derived from numbers that never touched it. Skipping keeps the
#: harness compilable and readable while making the unwired state resolve to
#: `unknown` (degraded), which is the honest verdict. (#2275)
#: An early `return`, not `vm.skip`. `vm.skip` landed in forge-std ~v1.7, and
#: v1.4.0 is the newest release whose Test/StdInvariant/Vm declare
#: `>=0.6.2 <0.9.0` — the only range compatible with a `pragma solidity =0.8.7`
#: target. So on any pre-0.8.13 target this emitted code that cannot compile,
#: and because the harness lands inside the target's `test` tree it took the
#: whole workspace down with it, including the invariant suite this phase
#: depends on: `Error (9582): Member "skip" not found`. A `return` works on
#: every forge-std and reaches the same verdict — the test does not assert, so
#: it neither reproduces nor clears. (#3423)
_UNWIRED_GUARD = (
    "        // Payoffs below are the ABSTRACT engine's own numbers; asserting\n"
    "        // over them fails by construction and is NOT target evidence.\n"
    "        // Wire the measurements, then set WIRED_TO_TARGET = true. (#2275)\n"
    "        if (!WIRED_TO_TARGET) {\n"
    '            emit log("' + _UNWIRED_SENTINEL + '");\n'
    "            return;\n"
    "        }\n"
)

_WIRED_FLAG_DECL = (
    "    // TODO(auditor): set true once the payoffs below are read from the\n"
    "    // deployed/forked target rather than the abstract engine's constants.\n"
    "    bool internal constant WIRED_TO_TARGET = false;\n"
)

_TEST_FN_OPEN_RE = re.compile(r"(function\s+test\w*\s*\([^)]*\)\s*public\s*\{)")


def _guard_unwired(body: str) -> str:
    """Inject the skip guard at the top of every ``test*`` function. (#2275)"""
    return _TEST_FN_OPEN_RE.sub(lambda m: m.group(1) + "\n" + _UNWIRED_GUARD.rstrip("\n"), body)


def _safe_filename(name: str) -> str:
    """A filesystem- and match-path-safe basename for a strategy id."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", name or "strategy") or "strategy"

_HARNESS_TEMPLATE = """\
// SPDX-License-Identifier: MIT
// audit-core Phase 5D: posture-C economic-race harness for strategy `{sid}` ({bug_class})
// Target: {target}
// Surfaced by the abstract incentive engine (honest {honest_raw} vs adversarial
// {adversarial_raw}, profit delta {delta_raw}). This harness encodes that race
// as a runnable Foundry PoC/invariant: the assertion HOLDS when honest
// participation is dominant and is VIOLATED exactly when the adversarial race
// reproduces a profit on the wired target.
//
// Run:  forge test --match-path {rel_path} -vvv
//   (or drive with echidna once the target wiring below is completed)
pragma solidity {pragma};

{test_import}
// TODO: import and deploy the real target ({target}), then set
// WIRED_TO_TARGET = true below. The path is deliberately left blank rather
// than guessed: a fabricated one named a source layout the target did not
// have, which reads as a path that was checked. (#3423)
// import {{{target}}} from "<path to {target}.sol, relative to this file>";

contract {contract} is Test {{
    // TODO: replace with the deployed / forked target instance.
    address internal target; // {target}

    function setUp() public {{
        // TODO: deploy or fork the target and fund the modelled actors.
    }}

{body}
}}
"""


def _scaled(value: object) -> int:
    """Scale an abstract payoff to a uint (×1e4), floored at 0 for Solidity.

    Non-finite inputs (``inf``/``nan``, incl. their string forms) scale to 0:
    ``int(round(float("inf") * 10000))`` raises ``OverflowError`` — outside the
    ``TypeError``/``ValueError`` guard — so guard finiteness up front and catch
    ``OverflowError`` as well. Payoffs are bounded so this is defensive (#1824)."""
    if not isinstance(value, (int, float, str)):
        return 0
    try:
        f = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(f):
        return 0
    try:
        return max(0, int(round(f * 10000)))
    except (OverflowError, TypeError, ValueError):
        return 0


def _sanitize_target(target: object) -> str:
    """Neutralise a free-text target label before it is interpolated into the
    generated Solidity. It only lands in ``//`` comments, but a target
    containing a newline would break out into a line that becomes real source in
    a harness posture B may ``forge test``; quotes could unbalance a Solidity
    string. Mirror the conservative cleaning ``_contract_name`` applies to
    ``sid`` (#1824)."""
    text = str(target)
    # Control chars (newline / CR / etc.) would end the // comment; quotes could
    # unbalance a string literal downstream.
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", text)
    text = text.replace('"', "").replace("'", "")
    text = re.sub(r"\s+", " ", text).strip()
    return text or "Target"


def _contract_name(sid: str) -> str:
    parts = re.split(r"[^0-9A-Za-z]+", sid)
    camel = "".join(p[:1].upper() + p[1:] for p in parts if p)
    return f"{camel or 'Strategy'}Race"


#: A call into the bundled base class, with its top-level argument count.
_SHIM_CALL_RE = re.compile(r"\b(assert[A-Za-z]+)\s*\(")

#: `function assertGe(uint256 a, uint256 b, string memory err)` in the shim.
_SHIM_DECL_RE = re.compile(r"\bfunction\s+(assert[A-Za-z]+)\s*\(([^)]*)\)")


def _top_level_args(text: str, open_paren: int) -> int:
    """How many top-level arguments the call starting at *open_paren* takes."""
    depth, count, seen = 0, 1, False
    i = open_paren
    while i < len(text):
        ch = text[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return count if seen else 0
        elif ch == "," and depth == 1:
            count += 1
        elif depth == 1 and not ch.isspace():
            seen = True
        i += 1
    return count if seen else 0


def shim_assertion_arities(shim: str) -> dict[str, set[int]]:
    """``name -> the argument counts the shim declares``. Pure. (#3593)"""
    out: dict[str, set[int]] = {}
    for m in _SHIM_DECL_RE.finditer(shim or ""):
        params = [a for a in m.group(2).split(",") if a.strip()]
        out.setdefault(m.group(1), set()).add(len(params))
    return out


def unsupported_assertions(source: str, shim: str) -> list[str]:
    """Calls in *source* the bundled *shim* cannot satisfy. Pure. (#3593)

    Decidable at generation time, because the generator ships `AuditCoreTest.sol`
    itself. It emitted a TWO-argument `assertGe` against a shim that declares
    only the three-argument form, and one generated line took down `forge build`
    AND `forge coverage` for the whole target — the auditor's own suites and the
    p5 invariant harnesses included. The expensive part is not the broken
    harness: it is that the error names a file nobody was working on, in a
    directory the auditor did not create.

    #3423 was the same tool breaking the same target's build with a different
    construct. The fix landed on that construct rather than on the invariant,
    which is what this checks. (#3593, #3423)
    """
    arities = shim_assertion_arities(shim)
    if not arities:
        return []
    # Count arguments over the CODE, not the text. Every assertion here carries
    # a human-readable failure message, and those messages contain commas — so
    # counting raw commas made a well-formed three-argument `assertGe(a, 0,
    # "…, so this …")` read as four and quarantined a harness that compiles.
    # `strip_noncode` is length-preserving, so offsets still line up.
    from audit_core.phases.p3_automated_triage._solparse import strip_noncode

    code = strip_noncode(source or "")
    bad: list[str] = []
    for m in _SHIM_CALL_RE.finditer(code):
        name = m.group(1)
        allowed = arities.get(name)
        if allowed is None:
            continue  # not one the shim owns — forge-std may declare it
        n = _top_level_args(code, m.end() - 1)
        if n not in allowed:
            call = f"{name}/{n}"
            if call not in bad:
                bad.append(call)
    return bad

def _write_sim_harness(
    strategy: dict, repo: Path, output_dir: Path, target: str,
) -> str:
    """Posture C — write a runnable Foundry economic-race harness for one
    strategy and return its path (relative to ``repo`` when nested under it)."""
    sid = str(strategy.get("id") or "strategy")
    bug_class = str(strategy.get("bugClass") or "22")
    target_ref = _sanitize_target(target)

    # Foundry only compiles `src` / `test` / `script`, so a harness written under
    # the audit output dir was NEVER discovered: posture B's
    # `forge test --match-path <path>` matched nothing and `forkValidation` was
    # structurally always "unknown" with degraded=True, whatever the target.
    # Write into the repo's `test/audit-core/` like `two_instance_harness`
    # already does. (#2276)
    # The root follows foundry.toml's `test` key: hardcoding `test/` wrote the
    # harness where `forge test` never collects it, so `--match-path` matched
    # nothing and the campaign silently ran zero tests. (#2261, #3313)
    harness_dir = audit_core_test_dir(repo) / _HARNESS_SUBDIR
    harness_dir.mkdir(parents=True, exist_ok=True)
    harness_file = harness_dir / f"{_safe_filename(sid)}.t.sol"
    rel_path = audit_core_test_rel(repo, _HARNESS_SUBDIR, harness_file.name)

    honest = _scaled(strategy.get("honestPayoff"))
    adversarial = _scaled(strategy.get("adversarialPayoff"))
    body_tmpl = _RACE_BODIES.get(sid, _GENERIC_BODY)
    body = body_tmpl.format(
        actors=int(strategy.get("actors") or 1),
        backing_bps=_scaled(
            (strategy.get("parameters") or {}).get("backingRatio", 0.85)),
        honest=honest, adversarial=adversarial,
        bug_class=bug_class, title=str(strategy.get("title") or ""), sid=sid,
    )

    body = _WIRED_FLAG_DECL + "\n" + _guard_unwired(body)

    # These land in the target's OWN test tree, so a pragma the target cannot
    # compile does not merely skip this harness — it breaks `forge build` for
    # the whole repository, taking the target's suite, the p5 property suite and
    # every hand-written PoC with it. The template hardcoded `^0.8.0` and a
    # forge-std import; on a 0.6.12 target that wrote five uncompilable files
    # into the workspace and left them there. Adopt the target's own pragma and
    # the shim that already exists for exactly this. (#3278, #3348)
    pragma = target_pragma(repo)
    content = _HARNESS_TEMPLATE.format(
        sid=sid, bug_class=bug_class, target=target_ref, rel_path=rel_path,
        contract=_contract_name(sid), body=body,
        pragma=pragma, test_import=test_import(pragma),
        honest_raw=strategy.get("honestPayoff"),
        adversarial_raw=strategy.get("adversarialPayoff"),
        delta_raw=strategy.get("profitDelta"),
    )
    if needs_shim(pragma):
        write_text(harness_dir / SHIM_FILENAME, shim_source(pragma))
    # A harness that cannot compile is QUARANTINED, never left in the target's
    # live test tree. `differential_harness` and `invariant_suite` both already
    # do this in this same phase; this generator did not, so one bad line broke
    # the whole target's build. (#3593)
    bad = unsupported_assertions(content, shim_source(pragma))
    if bad:
        rejected = harness_file.with_suffix(
            ".t.sol.quarantined-does-not-compile")
        write_text(rejected, f"// QUARANTINED: this harness calls {', '.join(bad)}, which the "
            f"bundled AuditCoreTest.sol does not declare, so it would break "
            f"`forge build` for the WHOLE target, the auditor's own suites and "
            f"the p5 invariant harnesses included. Kept here so the work is "
            f"recoverable. It is NOT a verdict about the target: nothing was "
            f"checked. (#3593)\n" + content)
        harness_file.unlink(missing_ok=True)
        log(PHASE, f"quarantined sim-harness (bad arity {bad}): {rejected}")
        return ""
    write_text(harness_file, content)
    log(PHASE, f"wrote sim-harness scaffold: {harness_file}")
    return rel_path


# ── Posture B — ingest a captured forge/echidna run into a verdict ───────────


def parse_validation_output(text: str) -> str:
    """Map a captured ``forge test`` / ``echidna`` output string to a verdict.

    ``reproduced``      — a harness invariant/test FAILED (the adversarial race
                          fired a profit / invariant violation).
    ``not-reproduced``  — the harness ran clean (honest stayed dominant).
    ``unknown``         — nothing conclusive (empty output, compile failure, no
                          parseable test result) — the caller marks it degraded.

    Pure string ingestion: never invokes a tool, so a captured fixture is
    covered directly without the toolchain present.
    """
    if not text or not text.strip():
        return "unknown"
    low = text.lower()

    # A harness that is still reading the abstract engine's constants proves
    # nothing about the target, whichever way it lands. Belt-and-braces for a
    # forge-std without `vm.skip`, where the guard surfaces as a failure. (#2275)
    if _UNWIRED_SENTINEL.lower() in low:
        return "unknown"

    repro = (
        "[fail" in low                 # forge: [FAIL. Reason: ...]
        or "falsified" in low          # echidna
        or "failed!" in low            # echidna text mode
        or ": failed" in low           # echidna "prop_x: failed"
        or "invariant violation" in low
    )
    if repro:
        return "reproduced"

    # No failure signal — only conclude "clean" on an explicit pass signal,
    # otherwise a compile error / empty run stays "unknown".
    clean = (
        "[pass]" in low                # forge
        or "passed!" in low            # echidna
        or ": passing" in low
        or "no violations" in low
        or bool(re.search(r"\b\d+\s+passed\b", low))
        or bool(re.search(r"\btest result:\s*ok\b", low))
    )
    if clean:
        return "not-reproduced"
    return "unknown"


def _run_and_validate(
    harness_rel: str, repo: Path, *, skip_tools: bool, timeout: int,
) -> tuple[str, bool]:
    """Posture B gate. Returns ``(forkValidation, degraded)``.

    Runs only when the toolchain is present; every absent/errored/timed-out/
    inconclusive path yields ``("unknown", True)`` — never a false reproduction
    or a false clean.
    """
    if skip_tools or not harness_rel:
        return "unknown", True

    proc = None
    if which("forge") and which("anvil"):
        proc = run(
            ["forge", "test", "--match-path", harness_rel, "-vv"],
            cwd=repo, timeout=timeout,
        )
    elif which("echidna") and which(CRYTIC_COMPILE):
        # echidna shells out to crytic-compile and ships none, so without it the
        # run dies at compile time and its output parses as `unknown` — an
        # absent dependency wearing the costume of an inconclusive campaign. The
        # flags stop crytic-compile's foundry backend skipping the test dir the
        # harness lives in, and stop its `forge clean` wiping the sibling
        # Foundry campaign's cache. (#3433)
        proc = run(
            ["echidna", harness_rel, *echidna_compile_flags(repo)],
            cwd=repo, timeout=timeout)
    else:
        return "unknown", True  # toolchain absent — candidate stands, no evidence

    if proc.returncode == 124:  # timed out in runner.run
        return "unknown", True
    verdict = parse_validation_output((proc.stdout or "") + "\n" + (proc.stderr or ""))
    return verdict, verdict == "unknown"


def scaffold_and_validate_strategies(
    result: dict,
    repo: Path,
    *,
    output_dir: Path | None,
    target: str = "",
    skip_tools: bool = False,
    timeout: int = 900,
) -> dict:
    """Wrap posture C (scaffold) + posture B (gated run) around an
    ``IncentiveSimResults`` dict, mutating each strategy in place with
    ``harnessPath`` / ``forkValidation`` / ``degraded``. Returns ``result``.
    """
    for strategy in result.get("strategies") or []:
        if output_dir is not None:
            strategy["harnessPath"] = _write_sim_harness(
                strategy, Path(repo), output_dir, target)
        verdict, degraded = _run_and_validate(
            strategy.get("harnessPath", ""), Path(repo),
            skip_tools=skip_tools, timeout=timeout)
        strategy["forkValidation"] = verdict
        strategy["degraded"] = degraded
    return result
