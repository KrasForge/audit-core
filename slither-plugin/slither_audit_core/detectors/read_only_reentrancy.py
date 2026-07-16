"""
Read-Only Reentrancy detector  (DASP-1 Reentrancy, read-only variant)

Finds an externally-reachable ``view``/``pure`` getter that exposes a state
variable which a sibling (non-view) function writes **after** an external call.

The hazard: an integrating protocol reads the getter *during* the callback of
the sibling's external call, before the post-call state write settles, and so
consumes a stale value (e.g. a share price / total-supply snapshot) — the
classic read-only reentrancy that drained Curve-integrating lending markets.

Why this belongs in a Slither plugin (and not only in the offline Python pass):
the check needs cross-function state overlap plus **write-after-call CFG
ordering**.  The offline ``reentrancy_pass.py`` approximates the ordering by
string-slicing from the first regex match with no real control-flow graph.
Slither gives the write-after-call ordering natively via node/IR traversal and
``all_state_variables_read()`` — the exact template as the shipped
``dual_path_state_conflict.py``.

Additive-only:
  * Cross-function reentrancy is already STOCK Slither (``reentrancy-eth`` /
    ``reentrancy-no-eth``) and is NOT reimplemented here.
  * Read-only reentrancy is the genuinely additive part — stock Slither lacks
    it — and is all this detector implements.

This detector is a *complement*, not a move: it fires only when the target
compiles.  The offline ``reentrancy_pass.py`` still runs on partial /
non-compiling source for triage and stays exactly as-is.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from slither.core.declarations import Function
from slither.core.variables.state_variable import StateVariable
from slither.detectors.abstract_detector import (
    AbstractDetector,
    DetectorClassification,
)
from slither.slithir.operations import (
    HighLevelCall,
    LibraryCall,
    LowLevelCall,
    Send,
    Transfer,
)

if TYPE_CHECKING:
    from slither.core.cfg.node import Node
    from slither.core.declarations import Contract


class ReadOnlyReentrancy(AbstractDetector):
    """Detect view getters exposing state a sibling writes after an external call."""

    ARGUMENT = "audit-core-read-only-reentrancy"
    HELP = "View getter exposes state a sibling writes after an external call (read-only reentrancy)"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.MEDIUM

    WIKI = "https://github.com/example/audit-core/docs/bug%20classes/01-reentrancy.md#read-only"
    WIKI_TITLE = "Read-Only Reentrancy"
    WIKI_DESCRIPTION = (
        "An externally-reachable view/pure getter returns a state variable that "
        "a sibling function writes AFTER making an external call.  An integrating "
        "protocol that reads the getter inside that external call's callback "
        "observes a stale value, before the post-call write settles.  Stock "
        "Slither's reentrancy-eth / reentrancy-no-eth detectors do not cover the "
        "read-only (view-side) variant."
    )
    WIKI_EXPLOIT_SCENARIO = (
        "1. `withdraw()` sends ETH to the caller (external call), then updates "
        "`totalShares` / `balances`.\n"
        "2. A view `getPrice()` returns a value derived from `totalShares`.\n"
        "3. The attacker reenters via the withdraw callback and calls a lending "
        "market that reads `getPrice()`.\n"
        "4. `getPrice()` returns the pre-write (stale) price → the market "
        "mis-values collateral → bad debt / theft."
    )
    WIKI_RECOMMENDATION = (
        "Apply checks-effects-interactions so state is written before the "
        "external call, or guard the view path with the same reentrancy lock "
        "(e.g. a `nonReentrantView` modifier that reverts while the mutex is "
        "held) so integrators cannot read mid-callback."
    )

    def _detect(self) -> list:
        results = []
        for contract in self.compilation_unit.contracts_derived:
            results.extend(self._check_contract(contract))
        return results

    # ── per-contract analysis ──────────────────────────────────────────

    def _check_contract(self, contract: Contract) -> list:
        results = []

        # Step 1: map each state variable to a sibling (non-view) function that
        #         writes it AFTER an external call (the write-after-call hazard).
        dirty: dict[StateVariable, Function] = {}
        for fn in contract.functions:
            if fn.is_constructor or fn.view or fn.pure:
                continue
            for var in self._writes_after_external_call(fn):
                dirty.setdefault(var, fn)

        if not dirty:
            return results

        # Step 2: flag externally-reachable view/pure getters that read a dirty var.
        seen: set[tuple[str, str]] = set()
        for fn in contract.functions:
            if not (fn.view or fn.pure):
                continue
            # Only public/external getters can be read by an integrating protocol
            # mid-callback; internal/private helpers are not a read-only surface.
            if fn.visibility not in ("public", "external"):
                continue

            exposed = {
                v for v in fn.all_state_variables_read()
                if isinstance(v, StateVariable) and v in dirty
            }
            for var in sorted(exposed, key=lambda v: v.name):
                writer = dirty[var]
                key = (fn.name, var.name)
                if key in seen:
                    continue
                seen.add(key)

                info = [
                    "Read-only reentrancy: view getter ",
                    fn,
                    " exposes ",
                    var,
                    " which ",
                    writer,
                    " writes after an external call.\n",
                    "An integrator reading ",
                    fn,
                    " mid-callback observes a stale value.\n",
                ]
                results.append(self.generate_result(info))

        return results

    # ── helpers ────────────────────────────────────────────────────────

    def _writes_after_external_call(self, fn: Function) -> set[StateVariable]:
        """State variables written after the first external call in *fn*.

        Nodes are walked in CFG order.  Writes are attributed only to nodes that
        come strictly after the node containing the first external call (the
        call node's own writes are skipped — conservative, fewer false
        positives).  This is the write-after-call ordering the offline regex
        pass can only approximate.
        """
        written_after: set[StateVariable] = set()
        seen_call = False
        for node in fn.nodes:
            if seen_call:
                for var in node.state_variables_written:
                    if isinstance(var, StateVariable):
                        written_after.add(var)
            elif self._node_makes_external_call(node):
                seen_call = True
        return written_after

    @staticmethod
    def _node_makes_external_call(node: Node) -> bool:
        """Whether a node hands control to another contract (external call).

        Library calls are excluded — they run in the caller's context and cannot
        reenter through an attacker-controlled callback.
        """
        for ir in node.irs:
            if isinstance(ir, (LowLevelCall, Send, Transfer)):
                return True
            if isinstance(ir, HighLevelCall) and not isinstance(ir, LibraryCall):
                return True
        return False
