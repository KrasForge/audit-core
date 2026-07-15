"""
Callback-Authentication detector  (flash-loan / AMM receiver-side auth)

A flash-loan lender or an AMM pool calls back into the *borrower / receiver*
contract mid-operation, handing it control with attacker-influenced arguments.
The receiver's callback is therefore a privileged entry point and must prove the
caller really is the expected lender / pool before acting:

  * **Caller authentication.** The callback must verify ``msg.sender`` is the
    lender / pool (a comparison, a caller-authority modifier, or the Uniswap-V3
    ``CallbackValidation.verifyCallback`` helper).  A callback with no caller
    check at all is directly callable by anyone, who can forge every argument.
  * **Initiator binding (flash loans).** ERC-3156 ``onFlashLoan`` and Aave
    ``executeOperation`` carry an ``initiator`` the receiver must bind to itself
    (``initiator == address(this)`` or an allow-list) — otherwise a third party
    can start a loan naming the victim as receiver and run the callback on
    attacker-chosen ``data``.

Why this belongs in a Slither plugin (and not only in the offline Python pass):
crediting a *delegated* guard needs **modifier-body inlining + the internal-call
graph + the internal-vs-external distinction**.  The offline
``callback_auth_scan.py`` approximates the last point with a ``this.foo()``
self-call text hack (a ``this.``-prefixed call must not be credited, because it
runs with ``msg.sender == address(this)``).  Slither draws that line soundly:
``InternalCall`` / ``LibraryCall`` edges and applied modifiers preserve the
callback's ``msg.sender`` and are followed; a ``HighLevelCall`` (external, which
is what ``this.foo()`` lowers to) does not preserve it and is not followed.  The
gap Slither actually closes over the single-file Python pass is a guard living in
an *imported base contract* — resolved natively once the target compiles.

Additive-only / complement, not a move:
  * The genuinely additive part is the sound context-preserving guard closure;
    all this detector implements is receiver-side callback authentication.
  * The detector fires only when the target compiles.  Integrator contracts
    import IERC3156 / Aave / Uniswap interfaces — the hardest class to compile in
    a sandbox — which is exactly where the single-file offline
    ``callback_auth_scan.py`` earns its keep.  That Python floor stays as-is.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from slither.core.cfg.node import NodeType
from slither.core.declarations import Function
from slither.detectors.abstract_detector import (
    AbstractDetector,
    DetectorClassification,
)
from slither.slithir.operations import (
    Binary,
    BinaryType,
    InternalCall,
    LibraryCall,
    SolidityCall,
)

if TYPE_CHECKING:
    from slither.core.cfg.node import Node
    from slither.core.declarations import Contract


# ── the receiver-side callbacks (mirror the offline pass' fingerprint set) ──
# Flash-loan callbacks carrying an ``initiator`` the receiver must bind.
_FLASHLOAN_INITIATOR_CBS = frozenset({"onFlashLoan", "executeOperation"})
# Flash-loan callbacks with no initiator argument; caller auth is the whole
# defence.
_FLASHLOAN_PLAIN_CBS = frozenset({
    "receiveFlashLoan", "onMorphoFlashLoan", "uniswapV3FlashCallback",
    "pancakeV3FlashCallback", "algebraFlashCallback",
})
# AMM swap / mint callbacks the pool invokes.
_DEX_CBS = frozenset({
    "uniswapV3SwapCallback", "uniswapV3MintCallback",
    "pancakeV3SwapCallback", "pancakeV3MintCallback",
    "algebraSwapCallback", "algebraMintCallback",
    "uniswapV2Call", "pancakeCall",
})
_ALL_CBS = _FLASHLOAN_INITIATOR_CBS | _FLASHLOAN_PLAIN_CBS | _DEX_CBS

# A caller-authority modifier: onlyPool / onlyVault / onlyBalancerVault / ...
_MODIFIER_AUTH_RE = re.compile(
    r"only[A-Za-z]*(?:Pool|Vault|Lender|Pair|Manager|Factory|Morpho|Aave|"
    r"Balancer|Trusted)\w*"
)
# The Uniswap-V3 periphery helper whose verifyCallback does the msg.sender ==
# pool check internally.
_VERIFY_CALLBACK_RE = re.compile(r"^(?:verifyCallback|CallbackValidation)")

_MSG_SENDER = "msg.sender"
_INITIATOR = "initiator"
_COMPARATORS = (BinaryType.EQUAL, BinaryType.NOT_EQUAL)


class CallbackAuth(AbstractDetector):
    """Detect flash-loan / AMM receiver callbacks that skip caller authentication."""

    ARGUMENT = "audit-core-callback-auth"
    HELP = "Flash-loan / AMM callback does not authenticate msg.sender (or bind initiator)"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.MEDIUM

    #: Python-detector shapes this plugin covers (for cross-layer dedup with the
    #: offline ``callback_auth_scan.py`` pass on ``(file, line-window, shape)``).
    SHAPES = (
        "unauthenticated-callback",
        "unverified-flashloan-initiator",
    )

    WIKI = "https://github.com/example/audit-core/docs/bug%20classes/02-access-control.md#callback-auth"
    WIKI_TITLE = "Unauthenticated Flash-Loan / AMM Callback"
    WIKI_DESCRIPTION = (
        "A flash-loan or AMM pool callback (onFlashLoan, executeOperation, "
        "uniswapV3SwapCallback, uniswapV2Call, ...) does not verify that "
        "msg.sender is the expected lender / pool, so anyone can call it directly "
        "with forged arguments and drive the receiver's approvals / balances.  A "
        "flash-loan callback that authenticates the caller but never binds "
        "`initiator` to address(this) is still attacker-initiatable.  Guards "
        "delegated to a modifier, an internal helper, or an inherited base "
        "contract are credited; a guard reached only through a `this.foo()` "
        "external self-call is not (it runs with msg.sender == address(this))."
    )
    WIKI_EXPLOIT_SCENARIO = (
        "1. A contract implements `uniswapV3SwapCallback(...)` that pays the pool "
        "from its own balance but never checks `msg.sender`.\n"
        "2. An attacker calls the callback directly with a forged `amount` and a "
        "pool address they control.\n"
        "3. The contract pays out its token balance / approvals to the attacker."
    )
    WIKI_RECOMMENDATION = (
        "Authenticate the caller in every pool / lender callback: compare "
        "msg.sender against the canonical pool (or use CallbackValidation."
        "verifyCallback), and for flash-loan callbacks additionally require "
        "`initiator == address(this)`."
    )

    def _detect(self) -> list:
        results = []
        seen: set[str] = set()
        for contract in self.compilation_unit.contracts_derived:
            results.extend(self._check_contract(contract, seen))
        return results

    # ── per-contract analysis ──────────────────────────────────────────

    def _check_contract(self, contract: Contract, seen: set[str]) -> list:
        results = []
        for fn in contract.functions:
            if fn.name not in _ALL_CBS:
                continue
            # The same inherited callback surfaces in every derived contract;
            # report it once (at its fully-resolved definition).
            if fn.canonical_name in seen:
                continue
            seen.add(fn.canonical_name)

            closure = self._context_preserving_closure(fn)

            if not self._authenticates_caller(fn, closure):
                kind = "AMM pool" if fn.name in _DEX_CBS else "flash-loan"
                results.append(self._report(
                    "unauthenticated-callback", fn,
                    f"is a {kind} callback that never verifies msg.sender is the "
                    "lender/pool (no msg.sender comparison, caller-authority "
                    "modifier or verifyCallback); a direct caller can forge the "
                    "callback and move the contract's funds"))
            elif fn.name in _FLASHLOAN_INITIATOR_CBS \
                    and not self._binds_initiator(closure):
                results.append(self._report(
                    "unverified-flashloan-initiator", fn,
                    "verifies the caller but never binds initiator to "
                    "address(this); a third party can start a flash loan naming "
                    "this contract as receiver, so the callback runs on "
                    "attacker-chosen data"))
        return results

    def _report(self, shape: str, fn: Function, why: str) -> object:
        info = [
            f"Callback auth [{shape}]: ",
            fn,
            f" {why}.\n",
        ]
        return self.generate_result(info)

    # ── context-preserving guard closure ────────────────────────────────

    def _context_preserving_closure(self, fn: Function) -> set:
        """Every function whose body runs in *fn*'s ``msg.sender`` context: *fn*
        itself, its applied modifiers, and the local helpers it reaches over
        ``InternalCall`` / ``LibraryCall`` edges — transitively.

        A ``HighLevelCall`` (external call, which is what a ``this.foo()``
        self-call lowers to) is *not* followed: it runs in a fresh message
        context where ``msg.sender`` becomes ``address(this)``, so a caller check
        reached only through it would not authenticate the original caller.  This
        is the sound replacement for the offline pass' ``this.``-prefix text
        hack.
        """
        seen: set = set()
        stack: list = [fn]
        while stack:
            f = stack.pop()
            if f is None or f in seen:
                continue
            seen.add(f)
            for mod in getattr(f, "modifiers", []):
                if mod not in seen:
                    stack.append(mod)
            for node in f.nodes:
                for ir in node.irs:
                    callee = self._inlinable_callee(ir)
                    if callee is not None and callee not in seen:
                        stack.append(callee)
        return seen

    @staticmethod
    def _inlinable_callee(ir) -> Function | None:
        """The local Function reached by a context-preserving (internal / library)
        call.  External ``HighLevelCall`` edges are deliberately excluded."""
        if isinstance(ir, (InternalCall, LibraryCall)):
            fn = getattr(ir, "function", None)
            if isinstance(fn, Function):
                return fn
        return None

    # ── caller authentication ───────────────────────────────────────────

    def _authenticates_caller(self, fn: Function, closure: set) -> bool:
        # 1. A caller-authority modifier applied anywhere in the closure.
        for f in closure:
            for mod in getattr(f, "modifiers", []):
                if _MODIFIER_AUTH_RE.search(mod.name):
                    return True
        # 2. A msg.sender comparison / require, or the verifyCallback helper,
        #    anywhere in the closure.
        for f in closure:
            if self._guards_on_variable(f, _MSG_SENDER):
                return True
            if self._calls_verify_callback(f):
                return True
        return False

    def _binds_initiator(self, closure: set) -> bool:
        for f in closure:
            if self._guards_on_variable(f, _INITIATOR):
                return True
        return False

    @staticmethod
    def _reads_named(reads, name: str) -> bool:
        return any(getattr(v, "name", None) == name for v in reads)

    @classmethod
    def _guards_on_variable(cls, fn: Function, name: str) -> bool:
        """Whether *fn* uses the variable *name* (``msg.sender`` / ``initiator``)
        inside a guard: an ``if`` condition, a ``require`` / ``assert``, or an
        equality/inequality comparison.  A bare read (e.g. passing msg.sender as
        an argument) is not a guard."""
        for node in fn.nodes:
            # An IF / condition node whose condition reads the variable.
            if node.type in (NodeType.IF, NodeType.IFLOOP) and cls._reads_named(
                node.variables_read, name
            ):
                return True
            for ir in node.irs:
                reads = getattr(ir, "read", [])
                if not cls._reads_named(reads, name):
                    continue
                if isinstance(ir, Binary) and ir.type in _COMPARATORS:
                    return True
                if isinstance(ir, SolidityCall) and cls._is_require_like(ir):
                    return True
        return False

    @staticmethod
    def _is_require_like(ir: SolidityCall) -> bool:
        fname = getattr(getattr(ir, "function", None), "name", "") or ""
        return fname.startswith("require") or fname.startswith("assert")

    @classmethod
    def _calls_verify_callback(cls, fn: Function) -> bool:
        for node in fn.nodes:
            for ir in node.irs:
                callee = getattr(ir, "function", None)
                cname = getattr(callee, "name", None)
                if cname and _VERIFY_CALLBACK_RE.search(cname):
                    return True
        return False
