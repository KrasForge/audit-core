"""Phase 5B.5 — the weird-token **differential** harness. (#3301)

``test_workspace`` already generated five adversarial token mocks into
``audit-output/p5_dynamic_analysis/mocks/``. They were written to the artifact
tree, not the Foundry test path, and nothing ever executed them: inert files that
made the workspace look equipped.

The set also missed the dimension that matters most empirically. Classifying the
480 labelled bugs in the Web3Bugs ground truth, a distinct cluster of the
generic-oracle-reachable ones is non-standard-token behaviour —

    "TokenHandler.safeTransferOut does not work on non-standard compliant
     tokens like USDT"
    "redeemToken can fail for certain tokens"
    "CompoundToNotionalV2.notionalCallback ERC20 return values not checked"

— and there was **no no-return/USDT mock, no blocklist mock, no pausable mock**.

**Why differential rather than an invariant.** These bugs have no property to
assert: the contract is not violating an invariant, it is behaving *differently*
against a token that does not follow the spec. The oracle is comparison, not
assertion —

    run the same call sequence against token mock A and token mock B; the
    outcomes must be equivalent (same accounting, or both revert).

A divergence is the finding. That reaches a class structural invariants provably
cannot, and it needs no property stated in advance.

**Which dimensions to run** comes from ``token_compatibility_matrix``. Now that
the matrix is no longer vacuous (#3302) it can route: a dimension it scored
``safe`` everywhere is not worth a run, and one it scored ``unsafe`` or
``unknown`` is. Running every mock blindly is the fallback, not the plan.

The matrix has two homes and the harness used to read only one. The dedicated
producer writes ``p1_fingerprinting/token-compatibility.json``; the aggregate
``composability_scan`` embeds the *same* payload under
``composability.tokenCompatibilityMatrix``. Both entrypoints looked at the
aggregate alone, so an auditor who ran ``token-compatibility-matrix`` on its own
— the tool this dependency is named after — got no routing at all and every mock
ran blindly, which is precisely the case #3301 set out to avoid.
:func:`resolve_token_compat` reads both, prefers the dedicated artifact, and
records which one answered so ``matrixSource`` distinguishes "routed from the
matrix" from "no matrix was found". (#3391)

**Seeded by the p2 scenarios.** A single injected call only reaches the shallow
state. ``scenario_seeds`` (#3320) lowers the p2 attack scenarios into ordered
call sequences, and this harness replays *the same* sequences against each token
pair before the injected call — which is the whole point of a differential: an
identical sequence run against two tokens, where any divergence is the token's.
Every prelude step carries revert parity too, because the two runs differ in
nothing but the token address, so a step that succeeds against the compliant
token and fails against the weird one is the USDT class showing up earlier in the
sequence. A step with no ABI signature is not replayed and is reported as such,
never guessed: a low-level call to a fabricated selector fails silently and looks
exactly like a step that ran.

**What this does not claim.** A generated suite that does not compile is not a
clean result. ``run_differential`` reports ``ran``/``skippedReason`` honestly and
never reports "no divergence" for a campaign that never executed — the same
empty-≠-clean contract the rest of the pipeline is held to.
"""

from __future__ import annotations

import re
import textwrap
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.codegen import encode_call as _encode_call
from audit_core.phases.p5_dynamic_analysis.codegen import splice as _splice
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME,
    needs_shim,
    shim_source,
)
from audit_core.runner import (
    audit_core_test_dir,
    audit_core_test_rel,
    log,
    run,
    which,
)

PHASE = "5B.5"

#: Retired: the harness path follows foundry.toml's `test` key now. (#3313)
_MOCK_SUBDIR = "mocks"
_SUITE_NAME = "Differential.t.sol"

#: Marker the generated assertions carry, so a divergence is recoverable from
#: ``forge test`` output without depending on Foundry's failure formatting.
DIVERGENCE_TAG = "AUDITCORE-DIVERGENCE"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── the mock set ────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class TokenMock:
    """One weird-token dimension: its contract, and what it is meant to expose.

    ``oracle`` names how a divergence is *decided* for this dimension, and it is
    the reason the set is not uniformly auto-driven. A relation that fires on
    correct code is worse than no relation, and naive parity is unsound for three
    of these:

    * ``revert-parity`` — the compliant token succeeds, the weird one must too.
      Sound for **no-return**: a token that returns nothing is still a token that
      moved the funds, so a protocol that reverts on it is broken. This is the
      dimension the ground truth names most often.
    * ``revert-and-balance-parity`` — additionally the same number of units must
      reach the target. Sound for **weird-decimals**, which moves identical
      integer amounts.
    * ``ledger-vs-delta`` — the protocol's own credited amount must equal the
      balance that actually arrived. Sound for **fee-on-transfer** *and* the only
      correct oracle for it: raw balance parity would fire on every correct
      contract, because the fee token genuinely delivers less. Requires a public
      per-account ledger to read, so this dimension is driven only when one is
      found.
    * ``state-consistency`` — no generic oracle. A **blocklist**/**pausable**
      token reverting is the token behaving as designed, and a **rebasing**
      balance changing under the protocol is the token behaving as designed; the
      bug is a *partial state update* around that, which cannot be decided
      without knowing the protocol's state machine. These ship as mocks (they
      were missing entirely, and a hand-written test needs them) but are not
      auto-driven, and the artifact says so rather than reporting a fabricated
      divergence.
    """

    dimension: str
    contract: str
    filename: str
    source: str
    exposes: str
    oracle: str = "revert-parity"

    @property
    def auto_driven(self) -> bool:
        return self.oracle != "state-consistency"


def _erc20_body(*, name: str, extra_state: str = "", transfer: str,
                transfer_from: str, approve: str, decimals: str = "18") -> str:
    """A minimal, self-contained ERC20 body.

    Deliberately **no forge-std import**: these files land in the target's own
    ``test`` tree, and a pre-0.8.13 target cannot compile forge-std — which is
    exactly how the generated invariant suite once broke ``forge build`` for a
    whole repository. A mock that breaks the target's build is worse than no
    mock.
    """
    return textwrap.dedent(f"""\
        // SPDX-License-Identifier: MIT
        // Auto-generated by audit-core (#3301): weird-token differential mock.
        pragma solidity >=0.6.0;

        contract {name} {{
            string public name = "{name}";
            string public symbol = "WT";
            uint8 public decimals = {decimals};
            uint256 public totalSupply;
            mapping(address => uint256) public balanceOf;
            mapping(address => mapping(address => uint256)) public allowance;
        {extra_state}
            function mint(address to, uint256 amount) public {{
                balanceOf[to] += amount;
                totalSupply += amount;
            }}

        {transfer}

        {transfer_from}

        {approve}
        }}
        """)


#: The full dimension set. ``standard`` is the baseline every other dimension is
#: compared against — the comparison is the oracle, so the baseline is not
#: optional.
TOKEN_MOCKS: dict[str, TokenMock] = {}


def _register(
    dimension: str, contract: str, exposes: str, source: str,
    *, oracle: str = "revert-parity",
) -> None:
    TOKEN_MOCKS[dimension] = TokenMock(
        dimension=dimension, contract=contract,
        filename=f"{contract}.sol", source=source, exposes=exposes, oracle=oracle,
    )


_register(
    "standard", "StandardToken",
    "the fully ERC20-compliant baseline every other dimension is diffed against",
    _erc20_body(
        name="StandardToken",
        transfer="""    function transfer(address to, uint256 amount) public returns (bool) {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        transfer_from="""    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
            if (allowance[from][msg.sender] != type(uint256).max) {
                allowance[from][msg.sender] -= amount;
            }
            balanceOf[from] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        approve="""    function approve(address spender, uint256 amount) public returns (bool) {
            allowance[msg.sender][spender] = amount;
            return true;
        }""",
    ),
)

# The dimension the old mock set was missing entirely, and the one the ground
# truth names most often ("does not work on non-standard compliant tokens like
# USDT"): `transfer`/`approve` that return NOTHING. A caller that checks
# `require(token.transfer(...))` reverts against it; a caller using SafeERC20
# does not — that difference is the finding.
_register(
    "no-return", "NoReturnToken",
    "USDT-style transfer/approve with no return value",
    _erc20_body(
        name="NoReturnToken",
        transfer="""    function transfer(address to, uint256 amount) public {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
        }""",
        transfer_from="""    function transferFrom(address from, address to, uint256 amount) public {
            if (allowance[from][msg.sender] != type(uint256).max) {
                allowance[from][msg.sender] -= amount;
            }
            balanceOf[from] -= amount;
            balanceOf[to] += amount;
        }""",
        approve="""    function approve(address spender, uint256 amount) public {
            allowance[msg.sender][spender] = amount;
        }""",
    ),
)

_register(
    "fee-on-transfer", "FeeOnTransferToken",
    "1% fee taken on every transfer, so the recipient receives less than `amount`",
    _erc20_body(
        name="FeeOnTransferToken",
        extra_state="    uint256 public feeBps = 100;\n",
        transfer="""    function transfer(address to, uint256 amount) public returns (bool) {
            uint256 fee = amount * feeBps / 10000;
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount - fee;
            return true;
        }""",
        transfer_from="""    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
            uint256 fee = amount * feeBps / 10000;
            if (allowance[from][msg.sender] != type(uint256).max) {
                allowance[from][msg.sender] -= amount;
            }
            balanceOf[from] -= amount;
            balanceOf[to] += amount - fee;
            return true;
        }""",
        approve="""    function approve(address spender, uint256 amount) public returns (bool) {
            allowance[msg.sender][spender] = amount;
            return true;
        }""",
    ),
    oracle="ledger-vs-delta",
)

_register(
    "rebasing", "RebasingToken",
    "balances scale with an external index, so a stored `amount` stops matching "
    "the holder's balance",
    _erc20_body(
        name="RebasingToken",
        extra_state="""    uint256 public index = 1e18;

        function rebase(uint256 newIndex) public { index = newIndex; }

        function scaledBalanceOf(address a) public view returns (uint256) {
            return balanceOf[a] * index / 1e18;
        }
""",
        transfer="""    function transfer(address to, uint256 amount) public returns (bool) {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        transfer_from="""    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
            if (allowance[from][msg.sender] != type(uint256).max) {
                allowance[from][msg.sender] -= amount;
            }
            balanceOf[from] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        approve="""    function approve(address spender, uint256 amount) public returns (bool) {
            allowance[msg.sender][spender] = amount;
            return true;
        }""",
    ),
    oracle="state-consistency",
)

_register(
    "blocklist", "BlocklistToken",
    "USDC/USDT-style blocklist: a transfer to a blocked address reverts",
    _erc20_body(
        name="BlocklistToken",
        extra_state="""    mapping(address => bool) public blocked;

        function setBlocked(address a, bool v) public { blocked[a] = v; }
""",
        transfer="""    function transfer(address to, uint256 amount) public returns (bool) {
            require(!blocked[msg.sender] && !blocked[to], "blocked");
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        transfer_from="""    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
            require(!blocked[from] && !blocked[to], "blocked");
            if (allowance[from][msg.sender] != type(uint256).max) {
                allowance[from][msg.sender] -= amount;
            }
            balanceOf[from] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        approve="""    function approve(address spender, uint256 amount) public returns (bool) {
            allowance[msg.sender][spender] = amount;
            return true;
        }""",
    ),
    oracle="state-consistency",
)

_register(
    "pausable", "PausableToken",
    "token-side pause: every transfer reverts while paused, which the "
    "protocol's own whenNotPaused modifier does nothing about",
    _erc20_body(
        name="PausableToken",
        extra_state="""    bool public paused;

        function setPaused(bool v) public { paused = v; }
""",
        transfer="""    function transfer(address to, uint256 amount) public returns (bool) {
            require(!paused, "paused");
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        transfer_from="""    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
            require(!paused, "paused");
            if (allowance[from][msg.sender] != type(uint256).max) {
                allowance[from][msg.sender] -= amount;
            }
            balanceOf[from] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        approve="""    function approve(address spender, uint256 amount) public returns (bool) {
            allowance[msg.sender][spender] = amount;
            return true;
        }""",
    ),
    oracle="state-consistency",
)

_register(
    "weird-decimals", "WeirdDecimalsToken",
    "0-decimal token: any hardcoded 1e18 scaling is wrong by 18 orders",
    _erc20_body(
        name="WeirdDecimalsToken", decimals="0",
        transfer="""    function transfer(address to, uint256 amount) public returns (bool) {
            balanceOf[msg.sender] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        transfer_from="""    function transferFrom(address from, address to, uint256 amount) public returns (bool) {
            if (allowance[from][msg.sender] != type(uint256).max) {
                allowance[from][msg.sender] -= amount;
            }
            balanceOf[from] -= amount;
            balanceOf[to] += amount;
            return true;
        }""",
        approve="""    function approve(address spender, uint256 amount) public returns (bool) {
            allowance[msg.sender][spender] = amount;
            return true;
        }""",
    ),
    oracle="revert-and-balance-parity",
)

BASELINE = "standard"

#: token-compatibility dimension → the mock dimensions that probe it. The matrix
#: names the hazard; the harness names the token that exhibits it.
_MATRIX_ROUTES: dict[str, tuple[str, ...]] = {
    "noReturnTransfer": ("no-return",),
    "feeOnTransfer": ("fee-on-transfer",),
    "rebasing": ("rebasing",),
    "blocklist": ("blocklist",),
    "pausable": ("pausable",),
    "zeroDecimals": ("weird-decimals",),
}


#: Where the token-compatibility matrix was found, in preference order. The
#: dedicated producer wins over the aggregate's embedded copy: both carry the
#: same payload, but the dedicated one is the artifact ``phase_inputs`` declares
#: and the one an auditor running the single tool produces. (#3391)
MATRIX_SOURCES: tuple[str, ...] = (
    "p1_fingerprinting/token-compatibility.json",
    "p1_fingerprinting/composability.json",
)


def resolve_token_compat(
    token_compat: dict | None = None,
    composability: dict | None = None,
) -> tuple[dict | None, str]:
    """The matrix to route from, and the artifact it came from. Pure.

    Returns ``(matrix, source)``. ``source`` is ``""`` when neither artifact
    carried one, which is what lets the caller report "no matrix was available"
    rather than letting a blind full-mock run read as a routing decision.

    A caller may hand either artifact in whole: ``token-compatibility.json`` *is*
    the matrix payload, while ``composability.json`` nests the identical payload
    under ``tokenCompatibilityMatrix``, so the aggregate is unwrapped one level
    before it is used.
    """
    if isinstance(token_compat, dict) and token_compat:
        # An aggregate handed in under the wrong keyword still resolves, and the
        # discriminator is the nested value's TYPE, not its presence: in
        # token-compatibility.json ``tokenCompatibilityMatrix`` is the row LIST,
        # in composability.json it is the whole sub-scan DICT. Routing from
        # nothing because a caller passed the aggregate here is the failure mode
        # this issue is about, so unwrap rather than reject.
        nested = token_compat.get("tokenCompatibilityMatrix")
        if isinstance(nested, dict):
            return nested, MATRIX_SOURCES[1]
        return token_compat, MATRIX_SOURCES[0]
    if isinstance(composability, dict):
        nested = composability.get("tokenCompatibilityMatrix")
        if isinstance(nested, dict) and nested:
            return nested, MATRIX_SOURCES[1]
    return None, ""


def matrix_examined(token_compat: dict | None) -> bool:
    """Whether the compatibility matrix actually looked at anything. (#3527)

    The same predicate ``select_dimensions`` routes on, named so the caller can
    qualify ``matrixSource`` with it. A matrix that examined nothing is present
    on disk and empty of evidence, and those two facts have to travel together.
    """
    summary = ((token_compat or {}).get("summary") or {})
    return isinstance(summary, dict) and bool(summary.get("examined"))


def select_dimensions(token_compat: dict | None) -> tuple[list[str], str]:
    """Which weird-token dimensions apply to this target, and why.

    Routed from ``token_compatibility_matrix``: a dimension it scored ``unsafe``
    or ``unknown`` anywhere is worth a differential run; one it scored ``safe``
    or ``notApplicable`` everywhere is not. Returns ``(dimensions, reason)``.

    With no matrix — or a matrix that examined nothing — every dimension runs and
    the reason says so. That is deliberately the *fallback*: running every mock
    blindly is more expensive and no more informative, and pretending a vacuous
    matrix means "no risk" is the bug #3302 fixed.
    """
    if not matrix_examined(token_compat):
        return (
            [d for d in TOKEN_MOCKS if d != BASELINE],
            "no token-compatibility matrix (or it examined nothing), so every "
            "dimension runs; this is a fallback, not a routing decision",
        )
    summary = ((token_compat or {}).get("summary") or {})
    unsafe = summary.get("unsafeCounts") or {}
    unknown = summary.get("unknownCounts") or {}
    chosen: list[str] = []
    reasons: list[str] = []
    for check, dims in _MATRIX_ROUTES.items():
        n_unsafe = int(unsafe.get(check, 0) or 0)
        n_unknown = int(unknown.get(check, 0) or 0)
        if n_unsafe or n_unknown:
            chosen.extend(d for d in dims if d in TOKEN_MOCKS and d not in chosen)
            reasons.append(f"{check}: {n_unsafe} unsafe, {n_unknown} undetermined")
    if not chosen:
        return [], (
            "the token-compatibility matrix scored every dimension safe or "
            "not-applicable across all examined functions, so no differential "
            "run is indicated"
        )
    return chosen, "; ".join(reasons)


# ── injection point ─────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class Injection:
    """Where a token address can be substituted into the target.

    ``kind`` is ``"param"`` (an entry point takes the token as an argument — the
    class where these bugs actually live, e.g. Connext's caller-supplied
    ``assetId``) or ``"constructor"``. Without one, the harness has nothing to
    vary and says so rather than emitting a suite that compares a target against
    itself.
    """

    kind: str
    function: str = ""
    signature: str = ""
    param_index: int = 0
    param_types: tuple[str, ...] = ()
    param_names: tuple[str, ...] = ()
    ctor_types: tuple[str, ...] = ()
    ctor_index: int = 0


_TOKEN_PARAM = re.compile(
    r"asset|token|currency|erc20|underlying", re.IGNORECASE,
)
#: A public per-account ledger the generated suite can read back — the accessor
#: the ``ledger-vs-delta`` oracle needs. Single-key only: a nested
#: ``holder => asset => amount`` getter takes two arguments and the generated
#: call would not compile.
_PUBLIC_LEDGER = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*uint\d*\s*\)\s*public\s+(\w+)\s*;",
)


def find_ledger(source_text: str) -> str:
    """Name of a public ``mapping(address => uint)`` getter, or ``""``.

    Its absence is not a failure — it means the ``ledger-vs-delta`` oracle cannot
    be expressed for this target, so the fee-on-transfer dimension is not driven
    rather than being driven with an unsound oracle.
    """
    text = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", source_text, flags=re.S))
    m = _PUBLIC_LEDGER.search(text)
    return m.group(1) if m else ""
_FUNC_RE = re.compile(
    r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{", re.DOTALL,
)
_CTOR_RE = re.compile(r"\bconstructor\s*\(([^)]*)\)", re.DOTALL)


def _split_params(raw: str) -> list[tuple[str, str]]:
    """``(type, name)`` per parameter; a nameless parameter gets ``""``."""
    out: list[tuple[str, str]] = []
    for part in raw.split(","):
        toks = part.replace("\n", " ").split()
        toks = [t for t in toks if t not in {"memory", "calldata", "storage", "payable"}]
        if not toks:
            continue
        if len(toks) == 1:
            out.append((toks[0], ""))
        else:
            out.append((toks[0], toks[-1]))
    return out


#: A parameter used AS a token: cast to an interface (`Erc20(u)`, `IERC20(u)`)
#: or called with an ERC-20 method (`u.transferFrom(...)`). Evidence rather than
#: a naming convention, which is what a single-letter parameter defeats. (#3527)
_TOKEN_IFACE_CALL = (
    r"\b(?:I?[A-Z]\w*(?:Erc|ERC)\w*|I?(?:Erc|ERC)\d*\w*|IERC20\w*)\s*\(\s*{name}\s*\)"
)
_TOKEN_METHOD_CALL = (
    r"\b{name}\s*\.\s*(?:transferFrom|transfer|approve|balanceOf|allowance)\s*\("
)


def _used_as_token(body: str, pname: str | None) -> bool:
    """Whether *pname* is used as an ERC-20 inside *body*. Pure. (#3527)"""
    name = (pname or "").strip()
    if not name or not body:
        return False
    escaped = re.escape(name)
    for pattern in (_TOKEN_IFACE_CALL, _TOKEN_METHOD_CALL):
        if re.search(pattern.format(name=escaped), body):
            return True
    return False


def _body_after(text: str, start: int) -> str:
    """The brace-balanced body that opens at or after *start*, or ``""``."""
    brace = text.find("{", start - 1)
    if brace == -1:
        return ""
    depth = 0
    for i in range(brace, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[brace:i + 1]
    return text[brace:]


def find_injection(source_text: str) -> Injection | None:
    """Find where a token address can be injected. Pure.

    Prefers an externally callable, state-changing function with an ``address``
    parameter whose name reads as an asset/token — the caller-supplied-asset
    shape. Falls back to a constructor ``address`` parameter. Returns ``None``
    when the token is hard-wired, which is a real answer: there is nothing to
    vary, so there is no differential to run.
    """
    text = re.sub(r"//[^\n]*", "", re.sub(r"/\*.*?\*/", "", source_text, flags=re.S))

    best: Injection | None = None
    for m in _FUNC_RE.finditer(text):
        name, raw, mods = m.group(1), m.group(2), m.group(3)
        if not re.search(r"\b(external|public)\b", mods):
            continue
        if re.search(r"\b(view|pure)\b", mods):
            continue
        params = _split_params(raw)
        body = _body_after(text, m.end())
        for i, (ptype, pname) in enumerate(params):
            if ptype != "address":
                continue
            # Name first, then USE-SITE evidence. A protocol that names its
            # token parameter `u` (for underlying) and its cToken `c` — the
            # reported target's `createMarket(address u, ..., address c, ...)`,
            # two token addresses in one function — matches no name pattern,
            # and the tool concluded "hard-wires its token: no external function
            # takes an asset/token address", which is false twice over. A
            # parameter cast to a token interface or called with an ERC-20
            # method IS a token address, whatever it is called. (#3527)
            if not (_TOKEN_PARAM.search(pname or "")
                    or _used_as_token(body, pname)):
                continue
            cand = Injection(
                kind="param", function=name,
                signature=f"{name}({','.join(t for t, _ in params)})",
                param_index=i,
                param_types=tuple(t for t, _ in params),
                param_names=tuple(n for _, n in params),
            )
            # Prefer the simplest signature: fewer parameters means fewer
            # synthesised arguments, so fewer ways for the call to revert for a
            # reason that has nothing to do with the token.
            if best is None or len(cand.param_types) < len(best.param_types):
                best = cand
    if best is not None:
        return best

    cm = _CTOR_RE.search(text)
    if cm:
        params = _split_params(cm.group(1))
        ctor_body = _body_after(text, cm.end())
        for i, (ptype, pname) in enumerate(params):
            if ptype == "address" and (
                _TOKEN_PARAM.search(pname or "")
                or _used_as_token(ctor_body, pname)
            ):
                return Injection(
                    kind="constructor",
                    ctor_types=tuple(t for t, _ in params), ctor_index=i,
                )
    return None


# ── suite generation ────────────────────────────────────────────────────


def _arg_for(ptype: str, *, token_expr: str, amount_expr: str) -> str:
    """A concrete Solidity expression for one synthesised argument."""
    t = ptype.strip()
    if t == "address":
        return token_expr
    if t.startswith(("uint", "int")):
        return amount_expr
    if t == "bool":
        return "true"
    if t == "bytes32":
        return "bytes32(0)"
    if t in {"bytes", "string"}:
        return '""'
    if t.endswith("[]"):
        return f"new {t[:-2]}[](0)"
    return f"{t}(0)"


def _call_args(inj: Injection, token_expr: str, amount_expr: str) -> str:
    args: list[str] = []
    for i, ptype in enumerate(inj.param_types):
        if i == inj.param_index:
            args.append(token_expr)
        else:
            args.append(_arg_for(ptype, token_expr=token_expr, amount_expr=amount_expr))
    return ", ".join(args)


def _pragma_for(source_text: str) -> str:
    m = re.search(r"pragma\s+solidity\s+([^;]+);", source_text)
    return (m.group(1).strip() if m else "^0.8.0")


#: How many seed sequences the differential replays. Every driven dimension gets
#: its own copy of each, so the suite grows as dimensions x sequences; the longest
#: sequences reach the deepest state, so they are the ones worth the build time.
MAX_SEED_SEQUENCES = 3


#: A well-formed ABI signature, `name(type,type)`. Checked rather than assumed:
#: scenario-seeds.json is on disk and hand-editable, and a malformed signature
#: would be spliced straight into the generated Solidity.
_ABI_SIG_RE = re.compile(r"^\w+\((?:[\w\[\]]+(?:,[\w\[\]]+)*)?\)$")


def _sig_param_types(signature: str) -> tuple[str, ...]:
    """The parameter types out of an ABI signature, or ``()``."""
    inner = signature[signature.find("(") + 1: signature.rfind(")")]
    return tuple(t.strip() for t in inner.split(",") if t.strip())


def select_seed_sequences(
    seeds: list[dict] | None, limit: int = MAX_SEED_SEQUENCES,
) -> tuple[list[dict], list[dict]]:
    """``(replayable, skipped)`` seed sequences. Pure.

    A sequence is replayable here only when *every* step carries a well-formed
    ABI signature: this harness calls the target directly rather than through
    ``Handler.sol``, and a step it cannot encode would have to be dropped
    mid-sequence, which silently changes the sequence into a different one.
    Skipped sequences are returned with a reason rather than filtered away.
    """
    usable: list[dict] = []
    skipped: list[dict] = []
    for seed in seeds or []:
        if not isinstance(seed, dict):
            continue
        steps = [s for s in (seed.get("steps") or []) if isinstance(s, dict)]
        if not steps:
            skipped.append({
                "id": str(seed.get("id") or ""),
                "reason": "the sequence lowered to no calls",
            })
        elif all(_ABI_SIG_RE.match(str(s.get("signature") or "")) for s in steps):
            usable.append(seed)
        else:
            skipped.append({
                "id": str(seed.get("id") or ""),
                "reason": (
                    "at least one step carries no usable ABI signature, so this "
                    "harness cannot encode the call; replaying a partial "
                    "sequence would silently be a different sequence"
                ),
            })
    usable.sort(key=lambda s: (-len(s.get("steps") or []), str(s.get("id") or "")))
    for seed in usable[limit:]:
        skipped.append({
            "id": str(seed.get("id") or ""),
            "reason": (
                f"beyond the {limit} sequence budget; the longest sequences "
                f"reach the deepest state and are replayed first"
            ),
        })
    return usable[:limit], skipped


def _seed_prelude(seed: dict) -> str:
    """The seed sequence as paired calls against both token pairs. Pure."""
    lines: list[str] = [
        f'// Seed sequence {seed.get("id", "")}: '
        f'{str(seed.get("title") or "")[:80]}',
        f'// Lowered from {seed.get("sourceArtifact") or "a p2 scenario"}. The '
        f'SAME sequence runs against both tokens.',
    ]
    for i, step in enumerate(seed.get("steps") or []):
        sig = str(step.get("signature") or "")
        types = _sig_param_types(sig)
        args_a = ", ".join(
            _arg_for(t, token_expr="address(a)", amount_expr="amount")
            for t in types
        )
        args_b = ", ".join(
            _arg_for(t, token_expr="address(b)", amount_expr="amount")
            for t in types
        )
        lines += [
            f'// {str(step.get("fromStep") or "")[:80]}',
            f'(bool okSeedA{i}, ) = address(ta).call(',
            f"    {_encode_call(sig, args_a)}",
            ");",
            f'(bool okSeedB{i}, ) = address(tb).call(',
            f"    {_encode_call(sig, args_b)}",
            ");",
        ]
    return "\n".join(lines)


def _seed_parity_checks(seed: dict, dim: str) -> str:
    """Revert parity on every prelude step. Pure.

    Sound for the same reason the injected call's is: the two runs differ in
    nothing but the token address, so a step that succeeds against the compliant
    token and reverts against the weird one is attributable to the token.
    """
    return "\n".join(
        f'assertEq(\n'
        f'    okSeedA{i}, okSeedB{i},\n'
        f'    "{DIVERGENCE_TAG} {dim} revert-parity in '
        f'{str(step.get("function") or "step")}"\n'
        f');'
        for i, step in enumerate(seed.get("steps") or [])
    )


def generate_suite(
    *,
    target_contract: str,
    import_path: str,
    injection: Injection,
    dimensions: list[str],
    source_text: str = "",
    ledger: str = "",
    seeds: list[dict] | None = None,
) -> str:
    """Render ``Differential.t.sol``. Pure.

    One test per **auto-driven** dimension: deploy two fresh target instances,
    fund and approve identically against the baseline token and the weird one,
    run the same call with the same arguments, and assert the outcomes are
    equivalent under that dimension's oracle (see :class:`TokenMock`).

    Assertions are per-dimension on purpose. A single uniform "same balances"
    check would fire on *correct* code for fee-on-transfer — the fee token
    genuinely delivers less — which is the false-positive trap that makes a
    relation worse than no relation. ``ledger`` is the public per-account
    accessor found in the target, and its absence simply drops the
    ``ledger-vs-delta`` assertion rather than substituting an unsound one.
    """
    pragma = _pragma_for(source_text) if source_text else "^0.8.0"
    test_import = (
        f'import {{Test}} from "./{SHIM_FILENAME}";'
        if needs_shim(pragma)
        else 'import {Test} from "forge-std/Test.sol";'
    )
    mock_imports = "\n".join(
        f'import {{{TOKEN_MOCKS[d].contract}}} from "./mocks/{TOKEN_MOCKS[d].filename}";'
        for d in [BASELINE, *dimensions]
    )
    ctor_args = ""
    # A no-arg `new Target()` against a constructor that REQUIRES arguments does
    # not compile, and the whole suite is quarantined for it: on the Mochi
    # target `MochiVault`'s only constructor takes `address _engine`. The
    # constructor-injection branch below already knows how to fill the argument
    # list; the default path did not use it. Fill placeholders whenever the
    # parser recovered a signature. (#3594)
    default_args = [
        _arg_for(ty, token_expr="address(0)", amount_expr="1")
        for ty in (injection.ctor_types or ())
    ]
    default_ctor = f"({', '.join(default_args)})" if default_args else "()"
    deploy_a = f"new {target_contract}{default_ctor}"
    deploy_b = f"new {target_contract}{default_ctor}"
    if injection.kind == "constructor":
        a_args = [
            _arg_for(t, token_expr="address(a)", amount_expr="1")
            if i == injection.ctor_index else
            _arg_for(t, token_expr="address(0)", amount_expr="1")
            for i, t in enumerate(injection.ctor_types)
        ]
        b_args = [x.replace("address(a)", "address(b)") for x in a_args]
        deploy_a = f"new {target_contract}({', '.join(a_args)})"
        deploy_b = f"new {target_contract}({', '.join(b_args)})"
        call_a = _call_args(injection, "address(a)", "amount")
        call_b = _call_args(injection, "address(b)", "amount")
    else:
        call_a = _call_args(injection, "address(a)", "amount")
        call_b = _call_args(injection, "address(b)", "amount")

    sequences, _ = select_seed_sequences(seeds)

    # A constructor injection resolves NO function to drive: `find_injection`
    # returns it with `function`/`signature`/`param_types` empty, because the
    # token is varied at construction and there is nothing else it knows to
    # call. The emitter interpolated those empties anyway and shipped
    # `abi.encodeWithSignature("", )` — a solc syntax error that failed
    # `forge build` for the WHOLE target repo, under `generated: true`. There is
    # no call to synthesise here, so the honest output is no call: the seed
    # prelude's revert parity is the differential, and with no seed sequence the
    # caller refuses to generate at all rather than emitting a test that asserts
    # nothing. (#3689)
    drives_call = bool(injection.signature and injection.function)

    tests: list[str] = []
    for dim in dimensions:
        mock = TOKEN_MOCKS[dim]
        ident = re.sub(r"[^A-Za-z0-9]", "_", dim)
        fn = injection.function
        # Every oracle below reads okA/okB, so all of them go when there is no
        # call to produce them. A constructor-injection run is carried by the
        # seed prelude's own revert parity, which compares the same sequence
        # against two deployments differing in nothing but the token.
        checks: list[str] = []
        if drives_call:
            # Revert-parity is the one assertion every driven dimension shares:
            # the compliant token succeeded, so the weird one must too. It is
            # what catches the USDT class, which the ground truth names most.
            checks.append(
                f'assertEq(\n'
                f'    okA, okB,\n'
                f'    "{DIVERGENCE_TAG} {dim} revert-parity in {fn}"\n'
                f');'
            )
            if mock.oracle == "revert-and-balance-parity":
                checks.append(
                    f'if (okA) {{\n'
                    f'    assertEq(\n'
                    f'        a.balanceOf(address(ta)), b.balanceOf(address(tb)),\n'
                    f'        "{DIVERGENCE_TAG} {dim} balance-parity in {fn}"\n'
                    f'    );\n'
                    f'}}'
                )
            elif mock.oracle == "ledger-vs-delta" and ledger:
                # NOT raw balance parity: the fee token genuinely delivers less,
                # so comparing the two targets' balances fires on correct code.
                # The real property is per-run — the protocol must credit what
                # ARRIVED, and it holds against the compliant token by
                # construction.
                checks.append(
                    f'if (okA && okB) {{\n'
                    f'    assertEq(\n'
                    f'        tb.{ledger}(actor), b.balanceOf(address(tb)),\n'
                    f'        "{DIVERGENCE_TAG} {dim} credited-vs-arrived in {fn}"\n'
                    f'    );\n'
                    f'}}'
                )

        drive_block = (
            f"(bool okA, ) = address(ta).call(\n"
            f"    {_encode_call(injection.signature, call_a)}\n"
            f");\n"
            f"(bool okB, ) = address(tb).call(\n"
            f"    {_encode_call(injection.signature, call_b)}\n"
            f");"
        ) if drives_call else ""

        def _test(
            name: str, prelude: str, extra: str, notice: str,
            *, _mock: TokenMock = mock, _checks: list[str] = checks,
            _drive: str = drive_block,
        ) -> str:
            template = textwrap.dedent(f"""\
                /// @notice {notice}
                /// @dev oracle: {_mock.oracle}
                function {name}(uint256 amount) public {{
                    amount = _bounded(amount);
                    StandardToken a = new StandardToken();
                    {_mock.contract} b = new {_mock.contract}();
                    {target_contract} ta = {deploy_a};
                    {target_contract} tb = {deploy_b};

                    a.mint(actor, amount * 8);
                    b.mint(actor, amount * 8);
                    vm.startPrank(actor);
                    a.approve(address(ta), type(uint256).max);
                    b.approve(address(tb), type(uint256).max);
                    __PRELUDE__
                    __DRIVE__
                    vm.stopPrank();

                    __SEEDCHECKS__
                    __CHECKS__
                }}
                """)
            template = _splice(template, "__PRELUDE__", prelude)
            template = _splice(template, "__DRIVE__", _drive)
            template = _splice(template, "__SEEDCHECKS__", extra)
            return _splice(template, "__CHECKS__", "\n".join(_checks))

        # The unseeded test IS the injected call. Without one it would deploy two
        # instances, assert nothing and pass — a green test that decided nothing,
        # which is worse than an absent one.
        if drives_call:
            tests.append(_test(
                f"testDifferential_{ident}", "", "", mock.exposes,
            ))
        for seed in sequences:
            seed_ident = re.sub(r"[^A-Za-z0-9]", "_", str(seed.get("id") or "seed"))
            tests.append(_test(
                f"testDifferentialSeeded_{ident}_{seed_ident}",
                _seed_prelude(seed),
                _seed_parity_checks(seed, dim),
                f"{mock.exposes}, reached through the p2 scenario sequence "
                f"{seed.get('id', '')}",
            ))

    template = textwrap.dedent(f"""\
        // SPDX-License-Identifier: MIT
        // Auto-generated by audit-core (#3301, #3320): weird-token differential
        // harness.
        //
        // The oracle here is COMPARISON, not assertion: the same call sequence is
        // run against a compliant token and a non-compliant one, and the outcomes
        // must be equivalent. A divergence is the finding, and needs no property
        // to have been stated in advance.
        //
        // testDifferential_* is the single injected call. testDifferentialSeeded_*
        // replays a p2 attack scenario first, so a seeded run is distinguishable
        // from an unseeded one by test name rather than folded into one number.
        pragma solidity {pragma};

        {test_import}
        import {{{target_contract}}} from "{import_path}";
        // Global import as well: a struct / enum / UDVT parameter type on the
        // driven function must be in scope for the synthesised arguments to
        // resolve, and a named-only import leaves them undeclared. (#2257)
        import "{import_path}";
        __MOCKIMPORTS__

        contract DifferentialTest is Test {{
            address internal actor = address(0xA11CE);
            {ctor_args}
            function _bounded(uint256 amount) internal pure returns (uint256) {{
                return (amount % 1e21) + 1e3;
            }}

            __TESTS__
        }}
        """)
    template = _splice(template, "__MOCKIMPORTS__", mock_imports)
    return _splice(template, "__TESTS__", "\n".join(tests))


# ── shell ───────────────────────────────────────────────────────────────


def write_mocks(repo: Path, dimensions: list[str]) -> list[str]:
    """Write the baseline + selected mocks into the **Foundry test tree**.

    Not ``audit-output/`` — a mock the compiler never sees is an artifact that
    makes the workspace look equipped and proves nothing. Returns repo-relative
    paths.
    """
    repo = Path(repo)
    out = audit_core_test_dir(repo) / _MOCK_SUBDIR
    out.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for dim in [BASELINE, *dimensions]:
        mock = TOKEN_MOCKS[dim]
        (out / mock.filename).write_text(mock.source)
        written.append(audit_core_test_rel(repo, _MOCK_SUBDIR, mock.filename))
    return written


@dataclass  # mutable builder: assembled step by step by run_differential_harness
class _Manifest:
    generated: bool = False
    mocks: list[str] = field(default_factory=list)
    suite: str = ""
    dimensions: list[str] = field(default_factory=list)
    driven: list[str] = field(default_factory=list)
    mockOnly: list[dict] = field(default_factory=list)
    routing: str = ""
    matrixSource: str = ""
    skippedReason: str = ""
    injectedCall: str = ""
    seedSequences: list[str] = field(default_factory=list)
    seedsSkipped: list[dict] = field(default_factory=list)


def parse_divergences(text: str) -> list[dict]:
    """Recover divergences from ``forge test`` output. Pure.

    Keys on the generated assertion message tag rather than on Foundry's failure
    formatting, so a formatting change in forge cannot silently turn a failing
    campaign into a clean one.
    """
    out: list[dict] = []
    seen: set[tuple[str, str, str]] = set()
    for m in re.finditer(
        rf"{DIVERGENCE_TAG}\s+(\S+)\s+(\S+)\s+in\s+(\w+)", text,
    ):
        key = (m.group(1), m.group(2), m.group(3))
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "dimension": m.group(1),
            "parity": m.group(2),
            "function": m.group(3),
            "note": (
                f"the same call to {m.group(3)}() behaved differently against a "
                f"{m.group(1)} token than against the compliant baseline "
                f"({m.group(2)})"
            ),
        })
    return out


#: One Foundry failure line: ``[FAIL: <reason>] testName(uint256) (runs: ...)``.
#: The reason itself contains ``]`` (``args=[...]``), so the anchor is the
#: bracket that a test NAME follows, not the first one. Pre-mid-2024 forge
#: printed ``[FAIL. Reason: <reason>]``, and a failure with no reason is a bare
#: ``[FAIL]``; only the colon form used to match, so on an older forge every
#: aborted test was invisible and the campaign read "no divergence".
_FAIL_RE = re.compile(
    r"\[FAIL(?:[:.]\s*(?:Reason:\s*)?(?P<reason>.*?))?\]\s+(?P<test>\w+)\s*\(")


def parse_unattributed_failures(text: str) -> list[dict]:
    """Failing tests whose failure is NOT a divergence. Pure. (#3690)

    A generated test can fail long before it compares anything: the synthesised
    constructor arguments are type-correct placeholders and nothing checks that
    the constructor accepts them, so a target that rejects ``address(0)`` reverts
    both deployments and the comparison never happens. Foundry reports that as
    ``[FAIL: ZeroAddress()]``, which carries no :data:`DIVERGENCE_TAG` — and
    "forge ran, and no divergence tag appeared" was read as ``ok``.

    So the campaign reported *no divergence* for a suite in which every test
    aborted in its own setup. That is the empty-is-not-clean contract failing on
    the one lane written to enforce it. These are neither clean nor a finding:
    they are undecided, and they have to be counted separately to say so.
    """
    out: list[dict] = []
    seen: set[str] = set()
    for m in _FAIL_RE.finditer(text):
        reason, test = m.group("reason") or "", m.group("test")
        if DIVERGENCE_TAG in reason or test in seen:
            continue
        seen.add(test)
        out.append({
            "test": test,
            "reason": reason.split(";")[0].strip()[:200],
            "note": (
                "this test failed before it compared anything, so it is "
                "UNDECIDED rather than clean. The usual cause is a synthesised "
                "constructor or call argument the target rejects"
            ),
        })
    return out


def run_forge_suite(
    repo: Path,
    *,
    contract: str,
    suite_file: str,
    tool: str,
    skip_tools: bool = False,
    timeout: int = 900,
    extra_args: Sequence[str] = (),
) -> dict:
    """Execute one generated ``test/audit-core`` suite, honestly. Shell.

    An absent binary, a build failure, or a run that executed no test are all
    reported as **not run** — never as "no divergence found". A campaign that did
    not execute is unknown, not clean.

    Parameterised over the suite so the sibling differential lanes drive the same
    runner (#3371). A second copy of this would be a second place for "forge
    printed nothing, so nothing diverged" to creep back in, which is the exact
    failure the honest-degradation wording here exists to prevent.
    """
    repo = Path(repo)
    result: dict = {
        "tool": tool, "ran": False, "ok": False,
        "skippedReason": "", "output": "", "divergences": [],
    }
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("forge"):
        result["skippedReason"] = "forge not found on PATH"
        return result
    if not (audit_core_test_dir(repo) / suite_file).is_file():
        result["skippedReason"] = f"no {suite_file} generated"
        return result

    proc = run(
        ["forge", "test", "--match-contract", contract,
         "--match-path", audit_core_test_rel(repo, "*"), *extra_args],
        cwd=repo, timeout=timeout,
    )
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    result["output"] = text
    executed = bool(re.search(r"\b\d+\s+tests?\s+(passed|failed)", text)) or bool(
        re.search(r"\[(PASS|FAIL)", text)
    )
    if not executed:
        result["skippedReason"] = (
            f"forge executed no {contract} test (build failure, or nothing "
            f"matched the suite path). This is 'not run', not 'no divergence'"
        )
        return result
    result["ran"] = True
    result["ok"] = True
    return result


def run_differential(
    repo: Path, *, skip_tools: bool = False, timeout: int = 900,
) -> dict:
    """Execute the generated weird-token suite and ingest its divergences."""
    result = run_forge_suite(
        repo, contract="DifferentialTest", suite_file=_SUITE_NAME,
        tool="forge test (differential)", skip_tools=skip_tools, timeout=timeout,
    )
    output = result.pop("output", "")
    result["unattributedFailures"] = []
    if not result["ran"]:
        return result
    divergences = parse_divergences(output)
    unattributed = parse_unattributed_failures(output)
    result["divergences"] = divergences
    result["unattributedFailures"] = unattributed
    # A test that aborted in its own setup decided nothing, so it can make the
    # campaign neither clean nor a finding. Only "every test reached its
    # comparison and none of them diverged" is ok. (#3690)
    result["ok"] = not divergences and not unattributed
    if unattributed and not divergences:
        result["skippedReason"] = (
            f"{len(unattributed)} generated test(s) failed before comparing "
            f"anything (first: {unattributed[0]['reason']}). The campaign "
            f"decided nothing, so this is UNDECIDED, not 'no divergence'"
        )
    return result


def differential_from_repo(
    repo: Path,
    sources: list[tuple[str, str]],
    *,
    token_compat: dict | None = None,
    seeds: dict | None = None,
    composability: dict | None = None,
    target_name: str | None = None,
    execute: bool = True,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Pick a target the same way the invariant suite does, then diff it.

    Selection is shared with the invariant harness on purpose: the two harnesses
    should be talking about the same contract, and a second, subtly different
    target-picker is how two artifacts end up describing different things.

    ``token_compat`` is ``p1_fingerprinting/token-compatibility.json`` and
    ``composability`` is ``p1_fingerprinting/composability.json``; either can
    supply the routing matrix and both are optional (see
    :func:`resolve_token_compat`). (#3391)
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _concrete_contracts,
        extract_entry_points,
    )

    best: tuple[str, str, str] | None = None
    best_count = -1
    for path, text in sources:
        for contract in _concrete_contracts(text):
            if target_name and contract != target_name:
                continue
            eps = extract_entry_points(text, contract)
            n = sum(1 for e in eps if e.mutability not in ("view", "pure"))
            if n > best_count:
                best_count, best = n, (path, contract, text)

    if best is None or best_count <= 0:
        return run_differential_harness(
            repo, token_compat=token_compat, composability=composability,
            seeds=seeds, execute=False,
            skip_tools=skip_tools, output_dir=output_dir,
        )
    path, contract, text = best
    return run_differential_harness(
        repo, target_contract=contract, import_path=path, source_text=text,
        token_compat=token_compat, composability=composability,
        seeds=seeds, execute=execute,
        skip_tools=skip_tools, output_dir=output_dir,
    )


def run_differential_harness(
    repo: Path,
    *,
    target_contract: str = "",
    import_path: str = "",
    source_text: str = "",
    token_compat: dict | None = None,
    seeds: dict | None = None,
    composability: dict | None = None,
    execute: bool = True,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Generate the weird-token differential harness and (optionally) run it.

    *seeds* is ``scenario-seeds.json``: the p2 attack scenarios lowered to call
    sequences (#3320). The replayable ones are run against each token pair before
    the injected call, so the differential reaches the state a scenario describes
    instead of only the first call. Absent, the harness behaves exactly as it did
    and the artifact says the run was unseeded.
    """
    repo = Path(repo)
    matrix, matrix_source = resolve_token_compat(token_compat, composability)
    dimensions, routing = select_dimensions(matrix)
    # Citing a source you have just described as empty gives the run an air of
    # evidence it does not have: the artifact reported
    # `matrixSource: p1_fingerprinting/token-compatibility.json` while its own
    # routing note said that matrix "examined nothing", and a reader who checks
    # only the source field concludes the run was routed. An empty upstream
    # must qualify the claim, not support it. (#3527)
    if matrix_source and not matrix_examined(matrix):
        matrix_source = (
            f"{matrix_source} (EMPTY: it examined nothing, so it did not route "
            f"this run)"
        )
    manifest = _Manifest(
        dimensions=list(dimensions), routing=routing, matrixSource=matrix_source,
    )
    ledger = find_ledger(source_text) if source_text else ""
    seed_rows = (seeds or {}).get("seeds")
    sequences, seeds_skipped = select_seed_sequences(
        seed_rows if isinstance(seed_rows, list) else None,
    )
    manifest.seedSequences = [str(s.get("id") or "") for s in sequences]
    manifest.seedsSkipped = seeds_skipped

    # Split the selected dimensions by whether a *sound* oracle exists for them.
    # Everything selected gets a mock written (the set was incomplete, and a
    # hand-written test needs blocklist/pausable/rebasing); only the ones with an
    # oracle are asserted on. Reporting the split is the point — "we shipped a
    # mock we do not drive" must not read as "we checked this dimension".
    driven = [
        d for d in dimensions
        if TOKEN_MOCKS[d].auto_driven
        and not (TOKEN_MOCKS[d].oracle == "ledger-vs-delta" and not ledger)
    ]
    manifest.mockOnly = [
        {
            "dimension": d,
            "reason": (
                "no public per-account ledger to read, so the credited-vs-arrived "
                "oracle cannot be expressed. A raw balance comparison would fire "
                "on correct code"
                if TOKEN_MOCKS[d].oracle == "ledger-vs-delta"
                else "no generic oracle: this token's divergence IS its designed "
                     "behaviour, and the bug would be a partial state update "
                     "around it, which needs the protocol's state machine"
            ),
            "mock": TOKEN_MOCKS[d].contract,
        }
        for d in dimensions if d not in driven
    ]
    manifest.driven = list(driven)

    if not dimensions:
        manifest.skippedReason = routing
    elif not source_text or not target_contract or not import_path:
        manifest.skippedReason = (
            "no target source supplied. The harness needs the contract to "
            "diff, not just the mock set"
        )
    elif not driven:
        manifest.mocks = write_mocks(repo, dimensions)
        manifest.skippedReason = (
            "every selected dimension lacks a sound generic oracle for this "
            "target; the mocks are written for hand-authored tests but nothing "
            "is auto-asserted. This is 'not checked', not 'clean'"
        )
    else:
        injection = find_injection(source_text)
        if injection is None:
            # State what was CHECKED, not a fact about the target. The old
            # wording asserted "no external function takes an asset/token
            # address" about a contract with two of them in one signature; a
            # wrong reason is worse than no reason, because it forecloses the
            # follow-up. (#3527)
            manifest.skippedReason = (
                f"could not determine {target_contract}'s token interface: no "
                f"external state-changing function and no constructor has an "
                f"`address` parameter that is either NAMED for a token "
                f"(asset/token/currency/erc20/underlying) or USED as one (cast "
                f"to an ERC-20 interface, or called with transfer/transferFrom/"
                f"approve/balanceOf) in its own body. Nothing was varied, so "
                f"this is UNDECIDED, not 'the token is hard-wired'"
            )
        elif not (injection.signature and injection.function) and not sequences:
            # Constructor injection with nothing to replay. The token varies at
            # construction and no function was resolved to drive against it, so
            # every generated test would deploy two instances and assert
            # nothing. Emitting that suite is how the tool came to write
            # `abi.encodeWithSignature("", )` into the target's Foundry tree and
            # fail `forge build` for the whole repo under `generated: true`.
            # Emit nothing and say why. (#3689)
            manifest.mocks = write_mocks(repo, dimensions)
            manifest.skippedReason = (
                f"{target_contract} takes its token at CONSTRUCTION and no "
                f"external state-changing function was resolved to drive "
                f"against it, so the only differential available is replaying a "
                f"p2 scenario sequence against the two deployments, and no "
                f"replayable sequence was supplied. The mocks are written for a "
                f"hand-authored test; run scenario-seeds first to drive them "
                f"automatically. Nothing was asserted, so this is UNDECIDED, "
                f"not 'clean'"
            )
        else:
            manifest.mocks = write_mocks(repo, dimensions)
            pragma = _pragma_for(source_text)
            harness_dir = audit_core_test_dir(repo)
            harness_dir.mkdir(parents=True, exist_ok=True)
            if needs_shim(pragma):
                (harness_dir / SHIM_FILENAME).write_text(shim_source(pragma))
            (harness_dir / _SUITE_NAME).write_text(generate_suite(
                target_contract=target_contract, import_path=import_path,
                injection=injection, dimensions=driven,
                source_text=source_text, ledger=ledger, seeds=sequences,
            ))
            manifest.suite = audit_core_test_rel(repo, _SUITE_NAME)
            manifest.generated = True
            # Which call the parity oracles actually watch. Without it a
            # constructor-injection run — where the balance and ledger oracles
            # are dropped because there is no okA/okB to condition them on —
            # reads exactly like a fully driven one. (#3689)
            manifest.injectedCall = (
                f"{injection.signature} ({injection.kind} injection at "
                f"parameter {injection.param_index})"
                if injection.signature and injection.function else
                "none: the token is injected at CONSTRUCTION, so the "
                "differential is the p2 seed sequence replayed against two "
                "deployments that differ only in the token. The balance-parity "
                "and credited-vs-arrived oracles need an injected call and are "
                "NOT asserted in this run"
            )
            _log(
                f"generated differential suite over {len(driven)} driven "
                f"dimension(s) via {injection.kind} injection "
                f"({injection.function or 'constructor'}); "
                f"{len(manifest.mockOnly)} mock(s) written but not auto-driven; "
                f"{len(sequences)} p2 scenario sequence(s) replayed"
            )

    campaign = (
        run_differential(repo, skip_tools=skip_tools)
        if execute and manifest.generated
        else {
            "tool": "forge test (differential)", "ran": False, "ok": False,
            "skippedReason": manifest.skippedReason or "suite not executed",
            "divergences": [],
        }
    )
    raw_div = campaign.get("divergences")
    divergences: list = raw_div if isinstance(raw_div, list) else []
    raw_unattr = campaign.get("unattributedFailures")
    unattributed: list = raw_unattr if isinstance(raw_unattr, list) else []
    result = {
        "dimensions": manifest.dimensions,
        # Driven = asserted on. mockOnly = the mock exists for a hand-authored
        # test but nothing checks it automatically, with the reason. Collapsing
        # the two would let "we shipped a mock" read as "we checked it". (#3301)
        "drivenDimensions": manifest.driven,
        "mockOnlyDimensions": manifest.mockOnly,
        "ledgerAccessor": ledger,
        "injectedCall": manifest.injectedCall,
        "routing": manifest.routing,
        # Which p1 artifact answered, or "" when neither did. Without it a
        # dimension list is ambiguous: "the matrix said run all six" and "no
        # matrix reached us, so we ran all six blindly" produced the same
        # field. (#3391)
        "matrixSource": manifest.matrixSource,
        "mocks": manifest.mocks,
        "suite": manifest.suite,
        "generated": manifest.generated,
        "skippedReason": manifest.skippedReason,
        "campaign": campaign,
        "divergences": divergences,
        # Which p2 scenarios this run replayed, and which it could not. A run
        # that reached only the first call and one that walked a 3-call attack
        # shape are different results, and the artifact has to say which. (#3320)
        "seedSequences": manifest.seedSequences,
        "seedsSkipped": manifest.seedsSkipped,
        # Tests that failed BEFORE they compared anything, e.g. a synthesised
        # constructor argument the target rejects. Neither clean nor a finding:
        # counted apart so the verdict cannot round them to either. (#3690)
        "unattributedFailures": unattributed,
        "seeding": (
            f"replayed {len(manifest.seedSequences)} p2 scenario sequence(s)"
            if manifest.seedSequences else
            "unseeded: no replayable scenario sequence was supplied, so each "
            "dimension is probed with a single injected call. Run "
            "scenario-seeds first to reach the state a p2 scenario describes"
        ),
        "summary": {
            "dimensionCount": len(manifest.dimensions),
            "drivenCount": len(manifest.driven),
            "mockOnlyCount": len(manifest.mockOnly),
            "divergenceCount": len(divergences),
            "unattributedFailureCount": len(unattributed),
            "seedSequenceCount": len(manifest.seedSequences),
            "executed": bool(campaign.get("ran")),
            # True when a real matrix picked the dimensions. False means the
            # selection was the unrouted fallback, which must never be read as
            # "the matrix said run everything". (#3391)
            "routedByMatrix": bool(manifest.matrixSource),
            # The whole point of the honest-degradation contract: a caller must
            # be able to tell "ran and found nothing" from "never ran" — and,
            # since #3690, from "ran and decided nothing", which used to be
            # reported as the first of those.
            "verdict": (
                "not run: result unknown, NOT clean" if not campaign.get("ran")
                else "divergences found" if divergences
                else "not decided: every generated test failed before it "
                     "compared anything, NOT clean" if unattributed
                else "no divergence"
            ),
        },
    }
    if output_dir is not None:
        import json

        from audit_core.artifact_io import atomic_write_text

        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "differential-harness.json",
            json.dumps(result, indent=2) + "\n",
        )
    return result
