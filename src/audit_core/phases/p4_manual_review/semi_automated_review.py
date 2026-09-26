"""
Phase 4B — Semi-Automated Review

Tool-assisted analysis producing structured output requiring auditor triage:
  4B.1 — Accounting Equation Extraction   (rg + slither-prop)
  4B.2 — Differential Review Prep         (diff + diffusc scaffold)
  4B.3 — MEV Surface Detection            (rg + semgrep; N/A for Soroban)
  4B.4 — Coverage-Gap Aggregation          (data aggregation)
  4B.5 — Fuzz Scaffold Generation          (fuzz-utils, slither-prop /
                                            proptest, cargo-fuzz for Soroban)
  4B.6 — Attack Checklist Generation       (12-objective × topRiskContracts)
  4B.7 — Off-Chain Actor Mapping           (rg)
  4B.8 — Cross-Contract Accounting         (graph × accounting correlation)

Soroban/Rust support: pass ``fingerprint={"framework": "soroban"}`` to
``run_semi_automated_review`` to activate Rust-specific code paths.

→ writes ``review-workspace.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.kernel import strip_noncode
from audit_core.models import (
    AccountingEquation,
    AccountingVar,
    AttackChecklistItem,
    CallbackAccountingHazard,
    CoverageGapAgg,
    CrossContractAccountingFlow,
    CrossContractAccountingReport,
    CrossContractInvariantLink,
    DiffTarget,
    FuzzScaffold,
    MevSurface,
    OffChainActorEntry,
    ReviewWorkspace,
    TokenFlowEdge,
)
from audit_core.phases.p4_manual_review import jev_review
from audit_core.phases.p4_manual_review.automated_review_prep import (
    _resolve_is_soroban,
)
from audit_core.runner import log, save_raw, tool_skip_reason, which

PHASE = "4B"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────


# Directory segments and filename markers that denote test / mock / build
# artifacts, or a vendored dependency tree. Excluded from the .sol source gather
# (mirrors the .rs test filter) so a mock's transfer/require/rounding does not
# pollute the accounting / auth / MEV scans, and a ``MockVault.sol`` is not
# picked up as an implementation of ``Vault`` by the substring match in
# ``_contract_files``.
#
# ``lib``/``libs`` joined the set together with the repo-wide walk in
# :func:`_sol_files`: the old four-root-dir glob never reached a Foundry
# ``lib/`` submodule, so walking the whole repo without excluding it would have
# scanned every vendored dependency as if it were the target. Mirrors the p1
# graph-analysis exclusion list. (#2376)
_SOL_EXCLUDE_DIRS: frozenset[str] = frozenset({
    "test", "tests", "mock", "mocks", "mockups", "script", "scripts",
    "node_modules", "out", "cache", "artifacts", "coverage", "target",
    "forge-std", "ds-test", "lib", "libs",
})


def _is_excluded_sol(path: Path, repo: Path) -> bool:
    """True when *path* is a test/mock/build ``.sol`` file that must not pollute
    the source scans. Keyed on the path's directory segments (relative to *repo*)
    and on the filename (``Mock*``/``*.t.sol``/``*.test.*``/``*.spec.sol``)."""
    try:
        parts = path.relative_to(repo).parts
    except ValueError:
        parts = path.parts
    for seg in parts[:-1]:                       # directory segments only
        if seg.lower() in _SOL_EXCLUDE_DIRS:
            return True
    name = path.name.lower()
    if "mock" in name:
        return True
    if name.endswith((".t.sol", ".spec.sol")) or ".test." in name:
        return True
    return False


def _sol_files(repo: Path, scope: dict | None = None) -> list[Path]:
    """The in-scope, non-test/mock ``.sol`` sources of *repo* — one resolver for
    the whole module.

    The 4B.1 / 4B.3 / 4B.7 gather used to be a fixed root glob over
    ``src``/``contracts``/``solidity``/``protocol`` that ignored ``scope.json``
    entirely, while 4B.8's :func:`_contract_files` — and the upstream p1
    graph analysis it correlates against — walked the whole repo. On any nested
    layout (``packages/*/contracts``, ``apps/``, ``core/``, ``contracts-v2/``)
    the accounting, MEV and off-chain-actor sections therefore came back empty
    and *indistinguishable from a clean target*, while 4B.8 still emitted
    conservation verdicts over contracts 4B.1 never opened. Resolve from
    ``scope["inScope"]`` when the engagement declares one, else walk the repo.
    (#2376)

    ``inScope`` is untrusted upstream input, so the p0 resolver's filtering is
    applied: a non-string entry is dropped, and an entry resolving *outside*
    *repo* — an absolute path or a ``..`` traversal — is skipped rather than
    read. An explicitly listed *file* is honoured as declared (the engagement
    outranks the heuristic); a listed *directory* is expanded with the
    test/mock/build filter still applied, as is the whole-repo fallback.
    """
    in_scope = (scope if isinstance(scope, dict) else {}).get("inScope")
    files: list[Path] = []

    if isinstance(in_scope, list) and in_scope:
        repo_root = repo.resolve()
        for entry in in_scope:
            if not isinstance(entry, str):
                continue
            candidate = repo / entry
            try:
                resolved = candidate.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(repo_root):
                continue                    # absolute path / ../ escapes the repo
            if resolved.is_dir():
                files.extend(
                    f for f in sorted(resolved.rglob("*.sol"))
                    if not _is_excluded_sol(f, repo)
                )
            elif candidate.suffix == ".sol":
                files.append(candidate)
    else:
        files = [
            f for f in sorted(repo.rglob("*.sol"))
            if not _is_excluded_sol(f, repo)
        ]

    # A file reachable both as an explicit entry and under a listed directory
    # must be scanned once.
    seen: set[Path] = set()
    unique: list[Path] = []
    for f in files:
        if f in seen:
            continue
        seen.add(f)
        unique.append(f)
    return unique


def _rs_source_files(repo: Path) -> list[Path]:
    """Return non-test .rs files under the repo."""
    return sorted(
        p for p in repo.rglob("*.rs")
        if "target" not in p.parts
        and not any(seg in p.parts for seg in ("tests", "test"))
    )


# Directory names that sit *inside* a crate and are therefore never the crate's
# own name.
_RS_NON_CRATE_DIRS: frozenset[str] = frozenset({
    "src", "bin", "tests", "test", "examples", "benches",
})


def _rs_crate_name(rs: Path, repo: Path) -> str:
    """The crate a Rust source belongs to.

    Both the Soroban accounting extractor and the fuzz-scaffold generator took
    the file's immediate parent (``parts[-2]``), which is ``src`` for the
    standard ``contracts/<crate>/src/lib.rs`` workspace layout — so every crate
    in a workspace collapsed into one bucket named ``"src"``: a single merged
    ``AccountingEquation`` whose ``contract`` matches no name in
    ``contractsCrossed`` (leaving 4B.8's fee, rounding, invariant-link and
    callback passes inert on Soroban targets), and exactly one fuzz scaffold for
    the whole workspace with the remaining crates silently getting none.

    Resolve the crate as the nearest ancestor holding a ``Cargo.toml``, else the
    nearest ancestor that is not a ``src``/``bin``/``tests``/``examples``
    sub-directory; the walk stops at *repo* so a Cargo.toml above the target
    can't name the crate. (#2385, #2387)
    """
    parents = list(rs.parents)
    for parent in parents:
        if (parent / "Cargo.toml").is_file():
            return parent.name
        if parent == repo:
            break
    for parent in parents:
        if parent.name and parent.name.lower() not in _RS_NON_CRATE_DIRS:
            return parent.name
        if parent == repo:
            break
    return rs.stem


def _as_list(value: object) -> list:
    """Coerce a possibly-null / non-iterable value to a safe list.

    Upstream artifacts routinely carry a present-but-null field (``"key":
    null``); ``dict.get(k, [])`` then returns the stored ``None`` and iterating /
    ``list()``-ing it aborts the whole 4B run. Normalise so callers can iterate
    unconditionally: ``None`` → ``[]``, a list is returned as-is, a tuple/set is
    listed, and any other scalar is wrapped in a one-element list (downstream
    element guards filter anything of the wrong shape)."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (tuple, set)):
        return list(value)
    return [value]


def _as_str(value: object) -> str:
    """Coerce a possibly-null scalar to a string (``None`` → ``""``).

    Guards the many ``x.get("k", "") + …`` / ``x.get("k", "").lower()`` sinks
    against a present-but-null field, which returns ``None`` and blows up on
    ``None + str`` / ``None.lower()``."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


# ── 4B.1  Accounting Equation Extraction ────────────────────────────────

_ACCOUNTING_RE = re.compile(
    r"\b(totalAssets|totalSupply|balanceOf|convertToShares|convertToAssets"
    r"|previewDeposit|previewRedeem|previewMint|previewWithdraw"
    r"|totalDebt|totalBorrowed|totalCollateral)\b",
)

# Ledger keywords that mark a fee/reward accumulator. Matched case-insensitively
# and *without* word boundaries, because the callers apply it to a declared
# identifier, where the keyword is normally a camelCase component
# (``protocolFee``, ``swapFee``, ``feeBps``, ``borrowIndex``) rather than the
# whole name. (#2381)
_FEE_RE = re.compile(
    r"fee|reward|accrued|pending|debt|liability|index",
    re.IGNORECASE,
)

# A division whose denominator is a word or an opening paren. The negative
# lookbehind ``(?<![/*])`` keeps ``//`` (line comment) and ``/*``/``*/`` (block
# comment) delimiters from matching; the ``[\w(]`` denominator class matches a
# parenthesised denominator such as the ERC4626 virtual-shares pattern
# ``amount / (totalAssets + 1)`` (previously a false negative). Applied to the
# pre-``//`` code slice so a trailing comment word can't false-positive.
_ROUNDING_RE = re.compile(r"(?<![/*])/\s*[\w(]")

# Lines that cannot contain arithmetic: an import path's `/` and a pragma's
# version `/` are not rounding. (#2353)
_NON_ARITHMETIC_LINE_RE = re.compile(r"^\s*(?:import\b|pragma\b|//|\*|/\*)")

# Regex to extract Solidity types from state variable declarations and
# function return types.  Matches patterns like:
#   uint256 public totalAssets;
#   mapping(address => uint256) balanceOf;
#   function totalAssets() ... returns (uint256)
_STATE_VAR_TYPE_RE = re.compile(
    r"^\s*(uint\d*|int\d*|address|bool|bytes\d*|string"
    r"|mapping\s*\([^)]+\))\s+(?:public\s+|private\s+|internal\s+|constant\s+|immutable\s+)*(\w+)",
)
_RETURNS_TYPE_RE = re.compile(
    r"returns\s*\(\s*(uint\d*|int\d*|address|bool|bytes\d*|string)\s*\)",
)

# Visibility / mutability modifiers that mark a contract state-variable
# declaration (as opposed to a local / loop variable).
_STATE_VAR_MODIFIER_RE = re.compile(
    r"\b(public|private|internal|external|constant|immutable)\b",
)

# Regex to detect share-price equations: numerator * or / denominator
# covering patterns like  amount * totalSupply / totalAssets()
_SHARE_EQUATION_RE = re.compile(
    r"((?:totalAssets|totalSupply|convertToShares|convertToAssets"
    r"|previewDeposit|previewRedeem|previewMint|previewWithdraw"
    r"|balanceOf)\b[^;]*(?:\*|/)[^;]*"
    r"(?:totalAssets|totalSupply|convertToShares|convertToAssets"
    r"|previewDeposit|previewRedeem|previewMint|previewWithdraw"
    r"|balanceOf)\b)",
)


def _extract_sol_type(line: str, var_name: str) -> str:
    """Try to extract the Solidity type for *var_name* from *line*."""
    # State variable declaration
    m = _STATE_VAR_TYPE_RE.match(line)
    if m and m.group(2) == var_name:
        return m.group(1).strip()
    # Function return type (e.g. function totalAssets() ... returns (uint256))
    if f"function {var_name}" in line or f"function {var_name}(" in line:
        rm = _RETURNS_TYPE_RE.search(line)
        if rm:
            return rm.group(1).strip()
    return ""


# Declared types that can hold a fee/reward *amount*: a number, or a per-account
# ledger. An ``address public feeRecipient`` / ``bool public feePaused`` is a
# config knob, not an amount, so feeding it to the fee-stacking correlation as
# an ``AccountingVar`` would be a fabricated signal. (#2381)
_FEE_TYPE_RE = re.compile(r"^(?:u?int\d*|mapping\b)")


def _fee_state_var(line: str) -> tuple[str, str]:
    """``(identifier, type)`` when *line* declares a fee/reward state variable,
    else ``("", "")``.

    The gate used to require ``_FEE_RE``'s whole-word token (``fee``/``reward``/
    ``accrued``/``pending``/``debt``/``liability``/``index``) to be *the declared
    identifier itself* and an ``=`` on the same line. camelCase is the ordinary
    convention — ``protocolFee``, ``swapFee``, ``performanceFee``, ``feeBps``
    have no word boundary before/after the keyword — and an uninitialised
    ``uint256 public fee;`` has no ``=``, so on most real targets nothing was
    ever tagged ``role="fee-reward"`` and ``_pass2_fee_propagation``'s
    ``fee-stacking`` / ``fee-truncation`` detection was dead. Match the keyword
    case-insensitively as a *substring of the declared identifier* and drop the
    ``=`` requirement, which the state-variable gate already makes redundant.
    (#2381)

    Still gated to a genuine contract state variable — typed, carrying a
    visibility/mutability modifier — so a local ``uint index = 0;`` loop counter
    is not tagged (#1919), and to a numeric/mapping type so a config address
    named after a fee is not read as an amount.
    """
    m = _STATE_VAR_TYPE_RE.match(line)
    if not m or not _STATE_VAR_MODIFIER_RE.search(line):
        return "", ""
    ident, var_type = m.group(2), m.group(1).strip()
    if not _FEE_TYPE_RE.match(var_type):
        return "", ""
    if not _FEE_RE.search(ident):
        return "", ""
    # A name the accounting classifier already owns (``totalDebt``) is recorded
    # once, under its own role — never a second time as a fee.
    if _classify_accounting_role(ident):
        return "", ""
    return ident, var_type


def extract_accounting_equations(
    repo: Path,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    *,
    role_answers: dict | None = None,
) -> list[AccountingEquation]:
    """4B.1 — Find accounting-related variables and flag rounding.

    For Soroban repos scans ``.rs`` files for ``i128``/``u128`` amount
    variables, ``token::Client`` interactions, and arithmetic operations.
    For EVM repos scans ``.sol`` files.

    *role_answers* (``{rel: {var: (JevAnswer, varType)}}``, from
    :func:`_jev_role_answers`) are the typed model's accounting-role Choices.
    The exact-name dictionary maps an unlisted name to ``""``, which gets no
    property stub, and the regex never even sees a ledger called ``_shares``.
    An answer fills a blank role, overrides a dictionary hit only above its own
    threshold, and adds a declared state variable the regex missed; the
    dictionary value stays beside it as ``heuristicValue``. (#3882)
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    if is_soroban:
        equations = _extract_rs_accounting(repo, value_flow, invariants)
        _log(f"extracted accounting equations from {len(equations)} Soroban crates")
        return equations

    per_contract: dict[str, AccountingEquation] = {}

    for sol in _sol_files(repo, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue

        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name

        contract_name = sol.stem

        acct_hits: list[AccountingVar] = []
        rounding_hits: list[str] = []
        share_equations: list[str] = []
        # 4B.1 reads *code*, never prose: every scan below runs over a comment-
        # and string-blanked copy of the file. Matching the raw text turned a
        # NatSpec sentence naming totalAssets/totalSupply into AccountingVar
        # entries for a contract that declares neither — fabricated variables
        # that then fed `_pass4_invariant_linking` and `_pass5_callback_hazards`
        # — and the hand-rolled `/* … */` line tracking this replaces only ever
        # gated the rounding check. `strip_noncode` is length- and newline-
        # preserving, so line numbers still index the raw source. (#2434)
        code_lines = strip_noncode(text).splitlines()

        # ``strict=False``: `strip_noncode` is length-preserving so the two line
        # lists agree, but a stray lone ``\r`` inside a comment span can still
        # cost a split — degrade to the shorter list rather than raise mid-run.
        for i, (line, code) in enumerate(
                zip(text.splitlines(), code_lines, strict=False), 1):
            # Every accounting term on the line, not just the first: a share
            # equation such as `amount * totalSupply / totalAssets` recorded
            # totalSupply and silently dropped totalAssets. (#2434)
            for m in _ACCOUNTING_RE.finditer(code):
                name = m.group(1)
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=name,
                    varType=_extract_sol_type(code, name),
                    role=_classify_accounting_role(name),
                ))
            fee_name, fee_type = _fee_state_var(code)
            if fee_name:
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=fee_name,
                    varType=fee_type,
                    role="fee-reward",
                ))
            # `_ROUNDING_RE` records any `/` followed by a word char or `(` as a
            # suspicious-rounding site. Comment and string spans are already
            # blanked above, but the `/` in a relative import path
            # (`"./interfaces/IVault.sol"`) or a pragma version range is still
            # not arithmetic — without that guard contracts with zero arithmetic
            # got an AccountingEquation and `_pass3_rounding_propagation`
            # escalated the flow's risk from low to medium on it. (#2353)
            if (not _NON_ARITHMETIC_LINE_RE.match(code)
                    and _ROUNDING_RE.search(code)):
                rounding_hits.append(f"{rel}:{i}: {line.strip()}")
            # Detect share-price equations (e.g. amount * totalSupply / totalAssets)
            seq = _SHARE_EQUATION_RE.search(code)
            if seq:
                share_equations.append(seq.group(1).strip())

        answers = (role_answers or {}).get(rel)
        if answers:
            acct_hits = _apply_role_answers(contract_name, acct_hits, answers)

        if acct_hits or rounding_hits:
            # Key by the file's relative path, not the bare stem: two files that
            # share a stem (``v1/Vault.sol`` and ``v2/Vault.sol``) must produce
            # distinct equations instead of silently merging into one.
            eq = per_contract.setdefault(
                rel,
                AccountingEquation(contract=contract_name),
            )
            eq.variables.extend(acct_hits)
            eq.suspiciousRounding.extend(rounding_hits)
            if share_equations and not eq.shareEquation:
                eq.shareEquation = share_equations[0]

    equations = list(per_contract.values())
    for eq in equations:
        eq.propertyStubs = _property_stubs(eq)
    _log(f"extracted accounting equations from {len(equations)} contracts")
    return equations


# The property a given accounting role is worth asserting, keyed by role. Used
# to name the per-equation stubs 4B.1 hands to Phase 5.
_ROLE_PROPERTIES: list[tuple[str, str]] = [
    ("totalAssets", "totalAssets_covers_liabilities"),
    ("totalSupply", "totalSupply_matches_minted"),
    ("sharePrice", "sharePrice_monotonic"),
    ("balance", "sum_of_balances_eq_totalSupply"),
    ("debt", "debt_never_exceeds_collateral"),
    ("fee-reward", "fee_never_exceeds_principal"),
]


def _property_stubs(eq: AccountingEquation) -> list[str]:
    """Names of the fuzz/formal properties this equation is worth checking with.

    ``AccountingEquation.propertyStubs`` was declared, rendered
    (``render.py`` prints a "Property stubs" line for it) and never written, so
    the section was always blank and Phase 5 got no per-contract starting point
    from 4B.1 at all. Derive one stub name per accounting role the extractor
    actually found on the contract, plus a round-trip property when a share
    equation was recovered — nothing is invented for a role that is not present,
    so an equation with no classified role still yields ``[]``. (#2444)
    """
    roles = {v.role for v in eq.variables if v.role}
    stubs = [
        f"echidna_{prop}()" for role, prop in _ROLE_PROPERTIES if role in roles
    ]
    if eq.shareEquation:
        stubs.append("echidna_deposit_redeem_round_trip_no_gain()")
    if eq.suspiciousRounding:
        stubs.append("echidna_rounding_always_favours_protocol()")
    return stubs


def _apply_role_answers(
    contract: str, hits: list[AccountingVar], answers: dict,
) -> list[AccountingVar]:
    """Fold 4.7's role answers into one file's variables. Pure. (#3882)"""
    out = list(hits)
    seen = {v.name for v in hits}
    for v in out:
        if v.name in answers:
            v.role, v.jev = jev_review.apply_role_answer(v.role, answers[v.name][0])
    for name, (ans, var_type) in answers.items():
        if name in seen:
            continue
        role, rec = jev_review.apply_role_answer("", ans)
        if role:
            out.append(AccountingVar(contract=contract, name=name, varType=var_type,
                                     role=role, jev=rec))
    return out


_NUMERIC_DECL_RE = re.compile(r"^(mapping\s*\(.*\)|u?int\d*)(?=[\s\[])")


def _jev_role_answers(repo: Path, scope: dict | None, js) -> dict:
    """Ask 4.7's role Choice for every numeric state variable, per contract. (#3882)"""
    from audit_core.jev_state import contract_context, functions

    items, keys = [], []
    for sol in _sol_files(repo, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name
        contracts: dict[str, tuple[dict, list[dict]]] = {}
        for f in functions(text):
            ctx = contract_context(text, f["start"])
            if ctx and ctx.get("kind") in ("contract", "abstract contract"):
                contracts.setdefault(ctx["contract"], (ctx, []))[1].append(f)
        for cname, (ctx, funcs) in contracts.items():
            variables: dict[str, tuple[str, str]] = {}
            for decl in ctx.get("stateDeclarations") or []:
                m = _NUMERIC_DECL_RE.match(decl)
                if not m or re.search(r"\bconstant\b", decl):
                    continue
                # `=(?!>)`: a mapping's `=>` is not an initializer.
                names = re.findall(r"[A-Za-z_]\w*", re.split(r"=(?!>)", decl)[0].rstrip("; "))
                if names:
                    variables[names[-1]] = (decl, m.group(1))
            if not variables:
                continue
            bodies = [text[f["start"]:f["end"]] for f in funcs
                      if any(re.search(rf"\b{re.escape(v)}\b", text[f["start"]:f["end"]])
                             for v in variables)]
            state = {"contract": cname,
                     "variables": [{"name": n, "declaration": d} for n, (d, _t) in variables.items()],
                     "functions": bodies}
            if not jev_review.fits(state):
                state["functions"] = []
            qs = {f"v:{n}": jev_review.role_question(n) for n in variables}
            items.append((state, qs))
            keys.append((rel, cname, variables))
    results = js.ask_many(items, consumers=[
        jev_review.consumer("review-workspace.json", f"accountingEquations[{rel}#{cname}]")
        for rel, cname, _v in keys])
    out: dict[str, dict] = {}
    for (rel, _cname, variables), res in zip(keys, results, strict=True):
        for n, (_d, var_type) in variables.items():
            ans = res.get(f"v:{n}")
            if ans is not None:
                out.setdefault(rel, {})[n] = (ans, var_type)
    return out


def _classify_accounting_role(name: str) -> str:
    mapping = {
        "totalAssets": "totalAssets",
        "totalSupply": "totalSupply",
        "balanceOf": "balance",
        "convertToShares": "sharePrice",
        "convertToAssets": "sharePrice",
        "previewDeposit": "sharePrice",
        "previewRedeem": "sharePrice",
        "previewMint": "sharePrice",
        "previewWithdraw": "sharePrice",
        "totalDebt": "debt",
        "totalBorrowed": "debt",
        "totalCollateral": "totalAssets",
    }
    return mapping.get(name, "")


# Rust/Soroban accounting keyword patterns
_RS_ACCOUNTING_RE = re.compile(
    r"\b(total_supply|total_assets|balance|amount|shares|tokens"
    r"|total_balance|reserve|deposit|withdraw|fee|reward)\b",
)
_RS_ROUNDING_RE = re.compile(r"/\s*[a-zA-Z0-9_]+\s*[;\)]")
_RS_SHARE_EQ_RE = re.compile(
    r"((?:total_supply|total_assets|balance|shares)\b[^;]*(?:\*|/)[^;]*"
    r"(?:total_supply|total_assets|balance|shares)\b)",
)


def _extract_rs_accounting(
    repo: Path,
    value_flow: dict | None = None,
    invariants: dict | None = None,
) -> list[AccountingEquation]:
    """Scan Rust sources for token/share accounting variables."""
    per_crate: dict[str, AccountingEquation] = {}

    for rs in _rs_source_files(repo):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(rs.relative_to(repo))
        except ValueError:
            rel = rs.name

        # The owning crate, not the file's parent directory — which is `src` for
        # every crate in a workspace. (#2385, #2387)
        crate_name = _rs_crate_name(rs, repo)

        acct_hits: list[AccountingVar] = []
        rounding_hits: list[str] = []
        share_equations: list[str] = []
        # Mirror the Solidity path and scan a comment-blanked copy. The old
        # guard only skipped a *full-line* `//` comment, so a trailing
        # `// uses a / b;` or an inline `/* ratio a / b; */` fabricated a
        # `suspiciousRounding` entry — and an AccountingEquation for a crate
        # that has none, which then fed `_pass3_rounding_propagation`. String
        # literals are kept (`strings=False`) because a Rust lifetime (`&'a T`)
        # is not a char literal and must not be blanked away. (#2436)
        code_lines = strip_noncode(text, strings=False).splitlines()

        # ``strict=False`` for the same degrade-never-raise reason as 4B.1.
        for i, (line, code) in enumerate(
                zip(text.splitlines(), code_lines, strict=False), 1):
            m = _RS_ACCOUNTING_RE.search(code)
            if m:
                name = m.group(1)
                # Determine type from i128/u128 annotations
                var_type = "i128" if "i128" in code else ("u128" if "u128" in code else "")
                acct_hits.append(AccountingVar(
                    contract=crate_name,
                    name=name,
                    varType=var_type,
                    role=_classify_rs_accounting_role(name),
                ))
            if _RS_ROUNDING_RE.search(code) and "/=" not in code:
                rounding_hits.append(f"{rel}:{i}: {line.strip()}")
            seq = _RS_SHARE_EQ_RE.search(code)
            if seq:
                share_equations.append(seq.group(1).strip())

        if acct_hits or rounding_hits:
            eq = per_crate.setdefault(
                crate_name,
                AccountingEquation(contract=crate_name),
            )
            eq.variables.extend(acct_hits)
            eq.suspiciousRounding.extend(rounding_hits)
            if share_equations and not eq.shareEquation:
                eq.shareEquation = share_equations[0]

    equations = list(per_crate.values())
    for eq in equations:
        eq.propertyStubs = _property_stubs(eq)
    return equations


def _classify_rs_accounting_role(name: str) -> str:
    mapping = {
        "total_supply": "totalSupply",
        "total_assets": "totalAssets",
        "balance": "balance",
        "amount": "balance",
        "shares": "sharePrice",
        "tokens": "balance",
        "total_balance": "totalAssets",
        "reserve": "totalAssets",
        "deposit": "balance",
        "withdraw": "balance",
        "fee": "fee-reward",
        "reward": "fee-reward",
    }
    return mapping.get(name, "")


# ── 4B.2  Differential Review Prep ──────────────────────────────────────


def _parse_diff_summary(summary: str, dep_path: str) -> tuple[list[str], int, int]:
    """Extract (modified files, added lines, removed lines) from a VendoredDep
    ``diffSummary`` — either ``git status --porcelain`` or ``git diff --stat``
    output (see provenance_check). Falls back to the dep path with 0 counts."""
    files: list[str] = []
    added = removed = 0
    for raw in summary.splitlines():
        line = raw.rstrip()
        if not line:
            continue
        mi = re.search(r"(\d+)\s+insertion", line)
        if mi:
            added = int(mi.group(1))
        md = re.search(r"(\d+)\s+deletion", line)
        if md:
            removed = int(md.group(1))
        if "files changed" in line or "file changed" in line:
            continue
        # git diff --stat: "path/to/file | 5 +++--"
        if "|" in line and re.search(r"\|\s*\d", line):
            files.append(line.split("|", 1)[0].strip())
            continue
        # git status --porcelain: "XY path" (two status chars, space, path)
        mp = re.match(r"^[ MADRCU?!]{1,2}\s+(.+)$", line)
        if mp:
            files.append(mp.group(1).strip())
    if not files:
        files = [dep_path]
    return files, added, removed


_DIFFUSC_SCAFFOLD = """\
#!/bin/sh
# 4B.2 differential-review scaffold for the locally-modified vendored dep
#   {reference}
# Modified files:
{modified}
#
# diffusc builds a differential fuzzing harness between the reference version of
# a contract and the modified one; run it against the upstream checkout to prove
# the local delta is behaviour-preserving (or find where it is not).
diffusc {reference} <path/to/upstream/reference> -t -V 0.8.20
"""


def prepare_diff_targets(
    repo: Path,
    provenance: dict | None = None,
    target_profile: dict | None = None,
    output_dir: Path | None = None,
) -> list[DiffTarget]:
    """4B.2 — Identify vendored deps that were modified from reference.

    Each target carries a ``diffuscScaffold``: the module docstring has always
    promised a diffusc scaffold and the field was declared, but nothing ever
    wrote it, so the promise was unbacked and a reviewer had no starting point
    for the differential run. (#2444)
    """
    targets: list[DiffTarget] = []
    # `dict.get(k, [])` only covers an ABSENT key: a provenance.json carrying an
    # explicit `"vendoredDeps": null` returned the stored None and iterating it
    # raised TypeError — and because 4B.2 runs second in the orchestrator, that
    # aborted the whole run before any review-workspace.json was written. The
    # last unguarded null sink in the module. (#2389)
    vendored = _as_list((provenance or {}).get("vendoredDeps"))

    for dep in vendored:
        if not isinstance(dep, dict):
            continue
        # VendoredDep is {path, locallyModified, diffSummary}. The old code read
        # reference/modified/addedLines fields that don't exist, so every target
        # came out blank and unmodified deps were never filtered. Key off the
        # real fields and skip deps with no local modification. (#1091)
        if not dep.get("locallyModified"):
            continue
        path = str(dep.get("path", ""))
        if not path:
            continue
        mod_files, added, removed = _parse_diff_summary(
            str(dep.get("diffSummary") or ""), path)
        slug = re.sub(r"[^A-Za-z0-9_]+", "_", path).strip("_") or "dep"
        scaffold = _write_scaffold(
            output_dir,
            f"diffusc_{slug}.sh",
            _DIFFUSC_SCAFFOLD.format(
                reference=path,
                modified="\n".join(f"#   {f}" for f in mod_files),
            ),
        )
        targets.append(DiffTarget(
            reference=path,
            modifiedFiles=mod_files,
            addedLines=added,
            removedLines=removed,
            diffuscScaffold=scaffold,
        ))

    _log(f"identified {len(targets)} diff targets")
    return targets


# ── 4B.3  MEV Surface Detection ────────────────────────────────────────

# A function name that inherently moves value. Matched against the signature
# line; a body doing swaps via an interface cast (see _INTERFACE_SWAP_RE) is
# caught separately.
_MEV_FUNC_RE = re.compile(
    r"function\s+(\w*(?:swap|exchange|trade|redeem|withdraw|deposit|mint|liquidat)\w*)"
    r"\s*\(",
    re.IGNORECASE,
)

# Any function signature — used to bound a body so an interface-cast swap inside
# a value-moving-but-not-swap-named function (harvest/rebalance/zap) is found.
_FUNC_SIG_RE = re.compile(r"function\s+(\w+)\s*\(")

# Swaps performed via an interface cast — e.g. ``IRouter(r).swapExactTokensForTokens(...)``,
# ``ISwapRouter(r).exactInput(...)`` or ``pool.swap(...)`` — inside a function
# whose own name isn't swap-like (harvest/rebalance/zap). Keyed on the member
# call (leading ``.``), so a plain ``function swap(...)`` signature — which has
# no preceding ``.`` — is not matched here and stays keyed by name (#1093).
# Constrained to known DEX selectors so a non-DEX member call whose name merely
# starts with "swap" — e.g. Gnosis Safe ``swapOwner(...)`` — no longer flags its
# enclosing function as an MEV surface (#…). Matches a bare ``.swap(`` (Uni V2
# pair / generic pool), the canonical Uniswap V2 ``swap{Exact,Tokens,ETH}…``
# selectors, and Uniswap V3 ``exactInput``/``exactOutput`` (Single) — but not
# ``swapOwner``/``swapProxy`` and friends.
_INTERFACE_SWAP_RE = re.compile(
    r"\.\s*(?:"
    r"swap\s*\("                                   # bare pool.swap(
    r"|swap(?:Exact|Tokens|ETH)\w*\s*\("          # Uni V2 canonical swap*
    r"|exactInput\w*\s*\(|exactOutput\w*\s*\("    # Uni V3
    r")",
    re.IGNORECASE,
)

# Slippage/min-output protection only. "deadline" is intentionally NOT here:
# it is a distinct protection tracked separately via has_deadline, and folding
# it in made every deadline-only function look slippage-protected.
#
# Includes Uniswap's canonical min-out / price-limit param names so a genuinely
# protected router swap is not false-positive-flagged as unprotected (#1093):
#   V2  amountOutMin / amountInMax
#   V3  amountOutMinimum / amountInMaximum / sqrtPriceLimitX96
_SLIPPAGE_RE = re.compile(
    r"\b(minOut|minAmount|minReturn|maxSlippage|slippage"
    r"|amountOutMin(?:imum)?|amountInMax(?:imum)?"
    r"|sqrtPriceLimitX96|limitSqrtPrice)\b",
    re.IGNORECASE,
)

# End of a function signature: the body's opening ``{``, or the ``;`` of a
# bodyless interface/abstract declaration. Everything before it is name,
# params, visibility, state mutability and returns.
_SIG_END_RE = re.compile(r"[{;]")

# Declared state mutability that moves no value, so slippage / deadline
# protection is meaningless for the function. (#2394)
_VIEW_MUTABILITY_RE = re.compile(r"\b(?:view|pure)\b")


def _strip_comments(text: str) -> str:
    """Remove ``/* … */`` block comments (incl. NatSpec ``/** … */``) and ``//``
    line comments so a commented-out or documentation mention of slippage /
    deadline (e.g. ``// add slippage later`` or ``@param deadline``) is not
    mistaken for real protection (#1094)."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _write_scaffold(output_dir: Path | None, filename: str, body: str) -> str:
    """Write *body* to ``<output_dir>/scaffolds/<filename>`` and return its path.

    Mirrors the p5/p6 scaffold writers so 4B's ``scaffoldPath`` /
    ``diffuscScaffold`` fields carry the same thing every peer phase's do — a
    path an auditor can open. Without an *output_dir* (the in-memory callers and
    most unit tests) the bare filename is returned and nothing is written, so
    the field still names the intended artifact rather than reading as "no
    scaffold". Degrades to ``""`` if the write fails: an unwritable output
    directory must not abort the review. (#2444)
    """
    if output_dir is None:
        return filename
    try:
        scaffold_dir = output_dir / "scaffolds"
        scaffold_dir.mkdir(parents=True, exist_ok=True)
        path = scaffold_dir / filename
        path.write_text(body)
    except OSError:
        return ""
    return str(path)


def _function_extent(lines: list[str], idx0: int) -> str:
    """Joined source of the function whose signature starts at 0-based line
    *idx0*, from that signature through its matching closing brace (or the
    ``;`` of a bodyless interface/abstract declaration).

    *lines* must be comment- and string-blanked source (:func:`strip_noncode`).
    Counting raw ``{``/``}`` characters let a brace inside a string literal —
    ``emit Note("closing brace: }")`` — close the function early, truncating the
    extent so its own ``minOut``/``deadline`` guards were never seen and a false
    ``missingProtection="both"`` was reported; symmetrically an unbalanced ``{``
    inside a literal ran the extent into the next function, whose guards then
    masked a real finding. (#2438)

    Scoping the slippage/deadline search to a single function's own extent
    stops a neighbouring function's ``minOut``/``deadline`` param — or any
    protection text further down the file — from suppressing a
    missing-protection finding on this function (#1094).

    Brace depth is tracked to the matching close with no hard line cap, so a
    swap-like function longer than the old 80-line window whose ``minOut`` /
    ``deadline`` guard sits past line 80 is no longer scanned without it (which
    produced a false ``missingProtection``)."""
    out: list[str] = []
    depth = 0
    started = False
    for j in range(idx0, len(lines)):
        out.append(lines[j])
        depth += lines[j].count("{") - lines[j].count("}")
        if "{" in lines[j]:
            started = True
        if started and depth <= 0:
            break
        # Bodyless declaration (interface/abstract): stop at its terminator so
        # the extent stays the signature and never runs into the next function.
        if not started and ";" in lines[j]:
            break
    return "\n".join(out)


def _function_is_bodyless(lines: list[str], idx0: int) -> bool:
    """True when the function whose signature starts at 0-based *idx0* is a
    bodyless interface/abstract declaration — terminated by ``;`` before any
    ``{`` (handles single- and multi-line signatures).

    Such a declaration has no body to protect, so the MEV scan must not flag it
    as missing slippage/deadline: a signature-only ``function swap(...) external;``
    otherwise always reported ``missingProtection="both"`` (false positive on
    every interface / abstract method).

    *lines* must be comment- and string-blanked (as for :func:`_function_extent`).
    The old per-line ``//``/``/* */`` regex stripping could not see a block
    comment spanning lines, so a commented-out function ran the scan on into the
    next real function's ``{``. (#2393)"""
    for j in range(idx0, len(lines)):
        if "{" in lines[j]:
            return False
        if ";" in lines[j]:
            return True
    return False


def _value_flow_functions(value_flow: dict | None) -> set[str]:
    """Collect function names that appear in value-flow transfer sites.

    A MEV surface is "value-changing" when its function shows up in the P1
    value-flow scan's transfer/flow sites or MEV target lists — that is the
    cross-reference the ``isValueChanging`` flag is documented to carry.

    Names are normalised to lowercase bare identifiers: the MEV target lists
    store ``"swap (contracts/Pool.sol)"`` and some sites use ``"Contract.func"``,
    so the trailing path annotation and any dotted prefix are stripped before
    matching against the function names surfaced by ``_MEV_FUNC_RE``.
    """
    if not isinstance(value_flow, dict):
        return set()

    funcs: set[str] = set()

    def _add(name: object) -> None:
        if not isinstance(name, str):
            return
        token = name.split("(", 1)[0].strip()      # drop " (path/File.sol)"
        token = token.rsplit(".", 1)[-1].strip()   # drop "Contract." prefix
        if token:
            funcs.add(token.lower())

    # Structured transfer/flow sites carry an explicit ``function`` field.
    for key in ("transferSites", "flowAnalysis"):
        for entry in value_flow.get(key) or []:
            if isinstance(entry, dict):
                _add(entry.get("function"))
            else:
                _add(entry)

    # MEV target lists are function-level and directly relevant here.
    mev = value_flow.get("mevExposure") or {}
    if isinstance(mev, dict):
        for key in ("sandwichTargets", "frontrunTargets", "backrunTargets"):
            for entry in mev.get(key) or []:
                _add(entry)

    return funcs


def detect_mev_surfaces(
    repo: Path,
    review_prep: dict | None = None,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    value_flow: dict | None = None,
    *,
    mev_answers: dict | None = None,
) -> list[MevSurface]:
    """4B.3 — Find value-changing functions missing slippage/deadline.

    MEV (miner/validator-extracted value) is an EVM-specific concern.
    For Soroban repos this function always returns an empty list — there
    is no mempool or front-running surface on Stellar.

    *mev_answers* (``{(file, line): answers}``) are the shared 1.10 MEV-vector
    Nouls plus the protection Choice for each candidate function. Verbs in
    the name and ``"deadline" in window`` decided this before, with five FP
    fixes on record, and a deadline check in a called internal function still
    read as missing. A candidate the model answered is a surface only when a
    vector clears its threshold and a protection is missing; the heuristic's
    verdict stays beside it as ``heuristicValue``. (#3880)
    """
    if _resolve_is_soroban(fingerprint, environment, scope):
        _log("MEV surface detection skipped (Soroban has no mempool)")
        return []

    # Cross-reference detected functions against value-flow transfer sites so
    # ``isValueChanging`` reflects real value movement. When no value_flow is
    # threaded through (or it carries no transfer sites) we cannot cross-
    # reference, so fall back to the detector's intent — ``_MEV_FUNC_RE`` only
    # matches inherently value-moving verbs — preserving the previous behaviour.
    vf_funcs = _value_flow_functions(value_flow)

    surfaces: list[MevSurface] = []

    for rel, i, func_name, missing in _mev_candidates(repo, scope):
        is_value_changing = (
            func_name.lower() in vf_funcs if vf_funcs else True
        )
        answers = (mev_answers or {}).get((rel, i))
        if answers:
            model_missing, rec = jev_review.apply_mev_answers(missing, answers)
            if model_missing:
                surfaces.append(MevSurface(
                    function=func_name, file=rel, line=i,
                    missingProtection=model_missing,
                    isValueChanging=is_value_changing, jev=rec,
                ))
            continue
        if not missing:
            continue
        surfaces.append(MevSurface(
            function=func_name,
            file=rel,
            line=i,
            missingProtection=missing,
            isValueChanging=is_value_changing,
        ))

    _log(f"found {len(surfaces)} MEV surfaces")
    return surfaces


def _mev_candidates(repo: Path, scope: dict | None):
    """Every value-moving, non-view, bodied function 4B.3 considers.

    Yields ``(file, line, name, missing)`` where *missing* is the heuristic's
    missing protection, ``""`` when it saw both. Split out of
    :func:`detect_mev_surfaces` so the typed-model shell asks about exactly
    the functions the heuristic judged, in the same order. (#3880)
    """
    for sol in _sol_files(repo, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name

        # 4B.3 reads *code*: match signatures on a comment- and string-blanked
        # copy, never the raw text. A commented-out
        # ``// function withdrawAll(address to) external {`` or a NatSpec
        # sentence naming ``function swapExactTokensForTokens()`` was reported as
        # an unprotected MEV surface at a line holding no code, and
        # `_function_is_bodyless` could not filter it. `strip_noncode` is length-
        # and newline-preserving, so the reported `line` still indexes the real
        # source. (#2393)
        code_lines = strip_noncode(text).splitlines()
        for i, code in enumerate(code_lines, 1):
            sig = _FUNC_SIG_RE.search(code)
            if not sig:
                continue

            func_name = sig.group(1)
            # Scope slippage/deadline detection to THIS function's own extent. A
            # fixed 30-line look-ahead spilled into a neighbouring function whose
            # minOut/deadline param — or an in-body comment like "// add slippage
            # later" / a NatSpec "@param deadline" — masked the missing-protection
            # finding (false negative). Comments and string literals are already
            # blanked, so no separate strip is needed here. (#1094)
            window = _function_extent(code_lines, i - 1)

            # A MEV surface is either a value-moving function BY NAME, or any
            # function whose body performs a swap via an interface cast
            # (harvest/rebalance/zap calling IRouter(r).swapXxx(...)) — the
            # latter previously slipped through name-only keying (#1093).
            name_is_swap = bool(_MEV_FUNC_RE.search(code))
            cast_swap = bool(_INTERFACE_SWAP_RE.search(window))
            if not (name_is_swap or cast_swap):
                continue

            # A `view`/`pure` function moves no value, so "missing slippage /
            # deadline protection" says nothing about it — mutability was never
            # checked, so all eight ERC-4626-mandated `max*`/`preview*` getters
            # (and any view getter with a value verb in its name) were reported
            # as unprotected MEV surfaces. Read the mutability off the signature
            # text: everything before the body's `{` / a declaration's `;`. (#2394)
            if _VIEW_MUTABILITY_RE.search(_SIG_END_RE.split(window, maxsplit=1)[0]):
                continue

            # A bodyless interface/abstract declaration has no body to protect —
            # skip it so a signature-only ``function swap(...) external;`` isn't
            # false-flagged as missing slippage/deadline.
            if _function_is_bodyless(code_lines, i - 1):
                continue

            has_slippage = bool(_SLIPPAGE_RE.search(window))
            has_deadline = "deadline" in window.lower()

            missing = "both"
            if has_slippage and has_deadline:
                missing = ""
            elif has_slippage:
                missing = "deadline"
            elif has_deadline:
                missing = "slippage"
            yield rel, i, func_name, missing


def _jev_mev_answers(repo: Path, scope: dict | None, js) -> dict:
    """Ask the shared 1.10 MEV request for every 4B.3 candidate. (#3880)"""
    from audit_core.jev_questions import mev_request

    items, keys = [], []
    for rel, line, _name, _missing in _mev_candidates(repo, scope):
        state, qs = mev_request(repo, rel, line)
        if state.get("skippedReason"):
            continue
        items.append((state, qs))
        keys.append((rel, line))
    results = js.ask_many(items, consumers=[
        jev_review.consumer("review-workspace.json", f"mevSurfaces[{rel}:{line}]")
        for rel, line in keys])
    return {k: r.answers for k, r in zip(keys, results, strict=True) if r.answers}


# ── 4B.4  Coverage-Gap Aggregation ──────────────────────────────────────


def _findings_cover_cluster(cluster_name: str, findings: list) -> bool:
    """Return ``True`` when a confirmed/suspicious *finding* covers the cluster.

    A cluster counts as *tested* when any finding references it: explicitly via
    a confirmed lead's ``matchesRiskCluster``, by naming the cluster in its
    ``reason``/``detector`` text, or by carrying a DASP ``category`` whose
    keyword also appears in the cluster name (the category-keyword convention
    used elsewhere in this module). Used by the raw-triage fallback of
    :func:`aggregate_coverage_gaps` so only genuinely uncovered clusters land
    in ``untestedRiskClusters`` (#1103).
    """
    cn = cluster_name.strip().lower()
    if not cn:
        return False
    cluster_cats = {k for k in _CATEGORY_TO_OBJECTIVES if k and k in cn}
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        # 1. Explicit cross-reference carried by confirmed leads.
        matched = str(finding.get("matchesRiskCluster", "") or "").strip().lower()
        if matched and matched == cn:
            return True
        category = str(finding.get("category", "") or "").lower()
        text = " ".join([
            category,
            str(finding.get("reason", "") or ""),
            str(finding.get("detector", "") or ""),
        ]).lower()
        # 2. Cluster named in the finding text.
        if cn in text:
            return True
        # 3. Shared DASP category keyword (connects category-tagged findings —
        #    e.g. suspicious items — to same-topic clusters).
        if cluster_cats and any(cat_key in category for cat_key in cluster_cats):
            return True
    return False


def aggregate_coverage_gaps(
    triage: dict | None = None,
    threat_model: dict | None = None,
    attack_surface: dict | None = None,
    review_prep: dict | None = None,
    coverage_analysis: dict | None = None,
    phase3_synthesis: dict | None = None,
    *,
    cluster_answers: dict | None = None,
) -> CoverageGapAgg:
    """4B.4 — Aggregate blind spots from all prior phases.

    When *phase3_synthesis* is provided it is preferred over raw *triage*:
    - ``unresolvedSuspicious`` is populated from synthesis priority-queue
      entries that received no boost (i.e. no confirmed lead backing).
    - ``untestedRiskClusters`` is populated from synthesis
      ``uncoveredRiskClusters`` (already cross-referenced) rather than
      the raw threat-model cluster list.
    - ``synthesisBlindSpots`` is populated from ``uncoveredRiskClusters``
      and ``unvalidatedHypotheses`` (audit dead zones).

    *cluster_answers* (``{cluster: {"f<i>": JevAnswer}}``) are 4.5's per-pair
    "does this finding address this cluster?" Nouls for the raw-triage
    fallback. The name / shared-DASP-keyword test let any reentrancy finding
    cover every reentrancy cluster (#1103); an answered cluster is covered
    only when some pair clears the threshold, the keyword verdict kept beside
    it. (#3877)
    """
    gaps = CoverageGapAgg()

    syn = phase3_synthesis if isinstance(phase3_synthesis, dict) else {}

    if syn:
        # Unresolved: priority-queue entries with no confirmed-lead boost. A
        # present-but-null ``reviewPriorityQueue`` (or a non-dict entry) must not
        # abort the run.
        for entry in _as_list(syn.get("reviewPriorityQueue")):
            if not isinstance(entry, dict):
                continue
            if not entry.get("boostReasons"):
                ep = _as_str(entry.get("entryPoint"))
                ac = _as_str(entry.get("accessControl"))
                label = f"{ep} [{ac}]" if ac else ep
                if label:
                    gaps.unresolvedSuspicious.append(label)

        # Untested clusters: synthesis already filtered to zero-coverage ones
        for name in _as_list(syn.get("uncoveredRiskClusters")):
            if isinstance(name, str) and name:
                gaps.untestedRiskClusters.append(name)

        # Synthesis blind spots = uncovered clusters + unvalidated hypotheses
        seen_blindspots: set[str] = set(gaps.untestedRiskClusters)
        for hypo in _as_list(syn.get("unvalidatedHypotheses")):
            if not isinstance(hypo, dict):
                continue
            rc = _as_str(hypo.get("riskCluster")) or _as_str(hypo.get("hypothesis"))
            if rc and rc not in seen_blindspots:
                seen_blindspots.add(rc)
                gaps.synthesisBlindSpots.append(rc)
    else:
        # Fallback: raw triage
        raw_triage = triage if isinstance(triage, dict) else {}
        suspicious = [
            x for x in _as_list(raw_triage.get("suspicious")) if isinstance(x, dict)
        ]
        suspicious.sort(
            key=lambda x: x.get("confidence", 0)
            if isinstance(x.get("confidence"), (int, float)) else 0,
            reverse=True,
        )
        for item in suspicious:
            # `dict.get(k, default)` only covers an ABSENT key: an entry
            # carrying an explicit `"title": null` returned None from the chained
            # defaults, failed the isinstance guard and was dropped from
            # `unresolvedSuspicious` entirely instead of falling back to its
            # detector — silently under-reporting unresolved leads, the
            # highest-confidence one first after the sort. (#2439)
            label = (_as_str(item.get("title"))
                     or _as_str(item.get("detector"))
                     or str(item))
            cat = _as_str(item.get("category"))
            if cat:
                label = f"{label} [{cat}]"
            gaps.unresolvedSuspicious.append(label)

        # Risk clusters with no matching confirmed/suspicious finding. Before
        # #1103 every threat-model cluster was dumped here unconditionally,
        # contradicting the "clusters with no findings" contract and — because
        # the CLI never threads synthesis — over-reporting on every run.
        findings = [
            f for f in (
                _as_list(raw_triage.get("confirmedLeads"))
                + _as_list(raw_triage.get("suspicious"))
            ) if isinstance(f, dict)
        ]
        tm = threat_model if isinstance(threat_model, dict) else {}
        for cluster in _as_list(tm.get("riskClusters")):
            name = cluster.get("name", str(cluster)) if isinstance(cluster, dict) else str(cluster)
            covered = _findings_cover_cluster(name, findings)
            answers = (cluster_answers or {}).get(name)
            if answers:
                covered, rec = jev_review.apply_cluster_answers(covered, answers)
                gaps.jev.setdefault("riskClusters", {})[name] = rec
            if not covered:
                gaps.untestedRiskClusters.append(name)

    # Zero-coverage functions from Phase 3.3
    ca = coverage_analysis if isinstance(coverage_analysis, dict) else {}
    for fn in _as_list(ca.get("zeroCoverageFunctions")):
        label = fn.get("function", str(fn)) if isinstance(fn, dict) else str(fn)
        gaps.zeroCoverageFunctions.append(label)

    # Untraced transfer sites from 4A
    rp = review_prep if isinstance(review_prep, dict) else {}
    for site in _as_list(rp.get("transferSites")):
        if isinstance(site, dict):
            label = f"{site.get('file', '')}:{site.get('line', '')}"
            gaps.untracedTransferSites.append(label)

    # Unguarded functions from 4A auth surface
    for entry in _as_list(rp.get("authSurface")):
        if isinstance(entry, dict) and not entry.get("modifiers"):
            gaps.unguardedStateWriters.append(
                f"{entry.get('file', '')}:{entry.get('function', '')}"
            )
        elif isinstance(entry, dict) and jev_review.model_unguarded(entry):
            # The tail test counted a pause modifier as a guard (#2456); the
            # typed model read it as pause-only / none with an arbitrary caller
            # reaching the write. Added, never removed. (#3861)
            label = f"{entry.get('file', '')}:{entry.get('function', '')}"
            gaps.unguardedStateWriters.append(label)
            gk = (entry.get("jev") or {}).get("guardKind") or {}
            gaps.jev.setdefault("unguardedStateWriters", {})[label] = {
                "heuristicValue": "guarded", "guardKind": entry.get("guardKind"),
                **{k: gk[k] for k in ("jevDecisionId", "jevProbability", "jevConfidence")
                   if k in gk},
            }

    _log(
        f"aggregated coverage gaps: {len(gaps.unresolvedSuspicious)} suspicious, "
        f"{len(gaps.untestedRiskClusters)} untested clusters, "
        f"{len(gaps.zeroCoverageFunctions)} zero-coverage"
    )
    return gaps


def _jev_cluster_answers(repo: Path, triage: dict | None, threat_model: dict | None,
                         js) -> dict:
    """Ask 4.5's per-pair Nouls, every pair of one cluster in one request. (#3877)"""
    from audit_core.jev_state import locus_state

    raw = triage if isinstance(triage, dict) else {}
    findings = [f for f in (_as_list(raw.get("confirmedLeads")) + _as_list(raw.get("suspicious")))
                if isinstance(f, dict)]
    tm = threat_model if isinstance(threat_model, dict) else {}
    clusters = [c for c in _as_list(tm.get("riskClusters")) if c]
    if not findings or not clusters:
        return {}
    bodies: list[dict | None] = []
    for f in findings:
        body = None
        if f.get("file") and f.get("line"):
            st = locus_state(repo, f"{f.get('file')}:{f.get('line')}")
            if not st.get("skippedReason"):
                body = {"function": st.get("function", "")}
        bodies.append(body)
    items, names = [], []
    for cluster in clusters:
        name = cluster.get("name", str(cluster)) if isinstance(cluster, dict) else str(cluster)
        state, qs = jev_review.cluster_request(cluster, list(zip(findings, bodies, strict=True)))
        if not jev_review.fits(state):
            state, qs = jev_review.cluster_request(cluster, [(f, None) for f in findings])
        items.append((state, qs))
        names.append(name)
    results = js.ask_many(items, consumers=[
        jev_review.consumer("review-workspace.json", f"coverageGaps.untestedRiskClusters[{n}]")
        for n in names])
    return {n: r.answers for n, r in zip(names, results, strict=True) if r.answers}


# ── 4B.5  Fuzz Scaffold Generation ─────────────────────────────────────


_SLITHER_PROP_SCAFFOLD = """\
#!/bin/sh
# 4B.5 property scaffold for {contract}
# Generate the ERC-20/ERC-4626 property suite, then fuzz it with Echidna.
slither-prop . --contract {contract}
echidna . --contract Test{contract} --config echidna.yaml
#
# Invariants this contract carries from the Phase-2 threat model:
{invariants}
"""

_PROPTEST_SCAFFOLD = """\
// 4B.5 property scaffold for crate `{contract}`
// Drive the crate's public entry points with proptest / cargo-fuzz.
//
// Invariants this crate carries from the Phase-2 threat model:
{invariants}
proptest! {{
    #[test]
    fn prop_accounting_conserved(amount in 0i128..i128::MAX) {{
        // TODO: exercise the entry points and assert the invariants above.
        let _ = amount;
    }}
}}
"""


def generate_fuzz_scaffolds(
    repo: Path,
    invariants: dict | None = None,
    *,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    output_dir: Path | None = None,
) -> list[FuzzScaffold]:
    """4B.5 — Generate fuzz harness scaffolds from invariants.

    For Soroban repos emits ``proptest`` and ``cargo-fuzz`` scaffolds
    targeting public ``pub fn`` entry points.  For EVM repos uses
    ``slither-prop`` if available.

    Each scaffold carries a ``scaffoldPath``, as every peer phase that emits
    scaffolds does. The field was declared and rendered but never written, so a
    4B.5 "scaffold" named a contract and a tool and pointed at nothing. (#2444)
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)
    scaffolds: list[FuzzScaffold] = []

    if is_soroban:
        # Emit one scaffold per Rust crate containing pub fn entry points
        fn_re = re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(")
        crates_seen: set[str] = set()
        for rs in _rs_source_files(repo):
            try:
                text = rs.read_text(errors="replace")
            except OSError:
                continue
            # The owning crate, not `src` — the dedupe below is keyed on this,
            # so the whole workspace used to collapse into a single scaffold and
            # every crate but the first silently got none. (#2385, #2387)
            crate_name = _rs_crate_name(rs, repo)
            if crate_name in crates_seen:
                continue
            if fn_re.search(text):
                crates_seen.add(crate_name)
                tool = "cargo-fuzz" if which("cargo-fuzz") else "proptest"
                scaffolds.append(FuzzScaffold(
                    contract=crate_name,
                    tool=tool,
                ))
    else:
        if not skip_tools and which("slither"):
            # Use the filtered gather so test/mock .sol files don't spawn
            # scaffolds for code that isn't in scope.
            for sol in _sol_files(repo, scope):
                scaffolds.append(FuzzScaffold(
                    contract=sol.stem,
                    tool="slither-prop",
                ))

    # Map invariants to their matching contracts/crates. Each invariant field
    # may be present-but-null; coerce lists and scalars so a null description /
    # related list can't abort the run.
    inv_map = invariants if isinstance(invariants, dict) else {}
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        for inv in _as_list(inv_map.get(category)):
            if not isinstance(inv, dict):
                continue
            inv_id = _as_str(inv.get("id"))
            inv_desc = _as_str(inv.get("description")).lower()
            inv_related = [_as_str(r).lower() for r in _as_list(inv.get("related"))]
            if inv_id:
                for sc in scaffolds:
                    sc_name = sc.contract.lower()
                    if (
                        sc_name in inv_desc
                        or sc_name in inv_id.lower()
                        or any(sc_name in r for r in inv_related)
                    ):
                        sc.invariantsCovered.append(inv_id)

    # Written last, so each scaffold body can name the invariants the mapping
    # above actually attached to it. (#2444)
    for sc in scaffolds:
        safe = re.sub(r"[^A-Za-z0-9_]+", "_", sc.contract).strip("_") or "target"
        covered = "\n".join(f"#   {i}" for i in sc.invariantsCovered) or "#   (none)"
        if sc.tool in ("proptest", "cargo-fuzz"):
            body = _PROPTEST_SCAFFOLD.format(
                contract=sc.contract,
                invariants=covered.replace("#", "//"),
            )
            sc.scaffoldPath = _write_scaffold(output_dir, f"prop_{safe}.rs", body)
        else:
            body = _SLITHER_PROP_SCAFFOLD.format(
                contract=sc.contract, invariants=covered,
            )
            sc.scaffoldPath = _write_scaffold(output_dir, f"prop_{safe}.sh", body)

    _log(f"generated {len(scaffolds)} fuzz scaffolds")
    return scaffolds


# ── 4B.6  Attack Checklist Generation ───────────────────────────────────

_OBJECTIVES: list[tuple[int, str]] = [
    (1, "steal-funds"),
    (2, "freeze-funds"),
    (3, "manipulate-state"),
    (4, "bypass-access-control"),
    (5, "break-invariants"),
    (6, "exploit-economic-flaws"),
    (7, "exploit-timing-ordering"),
    (8, "exploit-upgradeability"),
    (9, "leak-information"),
    (10, "exploit-error-handling"),
    (11, "exploit-cross-system"),
    (12, "exploit-deployment-init"),
]


# Mapping from DASP-10 category keywords to relevant objective numbers.
_CATEGORY_TO_OBJECTIVES: dict[str, set[int]] = {
    "reentrancy":       {1, 2, 7},   # steal-funds, freeze-funds, timing-ordering
    "access-control":   {4, 9},       # bypass-access-control, leak-information
    "arithmetic":       {1, 3, 5, 6}, # steal-funds, manipulate-state, break-invariants, economic
    "unchecked":        {1, 10},      # steal-funds, error-handling
    "dos":              {2, 13},      # freeze-funds (13 maps to no objective but signals DoS)
    "bad-randomness":   {3, 7},       # manipulate-state, timing-ordering
    "front-running":    {7, 6},       # timing-ordering, economic-flaws
    "time-manipulation":{7},          # timing-ordering
    "short-address":    {10},         # error-handling
    "unknown":          set(),
    "upgrade":          {8},          # exploit-upgradeability
    "oracle":           {6, 11},      # economic-flaws, cross-system
    "flash-loan":       {6, 1},       # economic-flaws, steal-funds
    "mev":              {7, 1},       # timing-ordering, steal-funds
}


def _infer_relevant_objectives(
    contract_name: str,
    threat_model: dict | None,
    triage: dict | None,
    phase3_synthesis: dict | None = None,
) -> set[int]:
    """Return the set of objective numbers relevant to *contract_name*.

    When *phase3_synthesis* is provided it is used instead of raw *triage*
    to source per-contract findings and category signals:
    - ``custodyLeadCrossRef`` replaces ``triage.confirmedLeads`` — each
      finding's detector name and reason text are scanned for category
      keywords.
    - ``reviewPriorityQueue`` entries whose ``entryPoint`` matches the
      contract name contribute via their ``accessControl`` and
      ``boostReasons`` text.
    - ``unvalidatedHypotheses`` whose ``riskCluster`` mentions the contract
      flag objectives that have no tool coverage yet (dead zones).
    """
    relevant: set[int] = set()

    tm = threat_model if isinstance(threat_model, dict) else {}

    # From threat-model risk clusters
    for cluster in _as_list(tm.get("riskClusters")):
        if not isinstance(cluster, dict):
            continue
        cluster_name = _as_str(cluster.get("name")).lower()
        contracts = _as_list(cluster.get("contracts"))
        # Check if this contract is in the cluster
        if contracts and not any(
            contract_name.lower() in _as_str(c).lower() for c in contracts
        ):
            continue
        # Map cluster name keywords to objectives
        for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
            if cat_key in cluster_name:
                relevant.update(obj_set)

    # From threat-model hypotheses mentioning this contract
    for hyp in _as_list(tm.get("hypotheses")):
        if not isinstance(hyp, dict):
            continue
        desc = (_as_str(hyp.get("description")) or _as_str(hyp.get("hypothesis"))).lower()
        if contract_name.lower() not in desc:
            continue
        for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
            if cat_key in desc:
                relevant.update(obj_set)

    syn = phase3_synthesis if isinstance(phase3_synthesis, dict) else {}

    if syn:
        cn_lower = contract_name.lower()

        # From synthesis custodyLeadCrossRef — confirmed leads in custody files
        for entry in _as_list(syn.get("custodyLeadCrossRef")):
            if not isinstance(entry, dict):
                continue
            if cn_lower not in _as_str(entry.get("file")).lower():
                continue
            for finding in _as_list(entry.get("findings")):
                if not isinstance(finding, dict):
                    continue
                text = (
                    _as_str(finding.get("detector")) + " " +
                    _as_str(finding.get("reason"))
                ).lower()
                for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
                    if cat_key in text:
                        relevant.update(obj_set)

        # From synthesis reviewPriorityQueue — entry points for this contract
        for entry in _as_list(syn.get("reviewPriorityQueue")):
            if not isinstance(entry, dict):
                continue
            ep = _as_str(entry.get("entryPoint")).lower()
            # entryPoint may be "Contract.function" or a file path
            if cn_lower not in ep:
                continue
            text = (
                _as_str(entry.get("accessControl")) + " " +
                " ".join(_as_str(b) for b in _as_list(entry.get("boostReasons")))
            ).lower()
            for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
                if cat_key in text:
                    relevant.update(obj_set)

        # From synthesis unvalidatedHypotheses — dead zones mentioning contract
        for hypo in _as_list(syn.get("unvalidatedHypotheses")):
            if not isinstance(hypo, dict):
                continue
            rc = (_as_str(hypo.get("riskCluster")) + " " + _as_str(hypo.get("hypothesis"))).lower()
            if cn_lower not in rc:
                continue
            for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
                if cat_key in rc:
                    relevant.update(obj_set)
    else:
        # Fallback: raw triage confirmed leads with DASP categories
        raw_triage = triage if isinstance(triage, dict) else {}
        for lead in _as_list(raw_triage.get("confirmedLeads")):
            if not isinstance(lead, dict):
                continue
            file_field = _as_str(lead.get("file"))
            if contract_name.lower() not in file_field.lower():
                continue
            category = _as_str(lead.get("category")).lower()
            for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
                if cat_key in category:
                    relevant.update(obj_set)

        # From Phase 3 suspicious items with categories
        for item in _as_list(raw_triage.get("suspicious")):
            if not isinstance(item, dict):
                continue
            file_field = _as_str(item.get("file"))
            if contract_name.lower() not in file_field.lower():
                continue
            category = _as_str(item.get("category")).lower()
            for cat_key, obj_set in _CATEGORY_TO_OBJECTIVES.items():
                if cat_key in category:
                    relevant.update(obj_set)

    return relevant


def _priority_objective_nums(target_profile: dict | None) -> set[int]:
    """Objective numbers the target-profile marks as priorities (4B.6, #1274).

    ``target-profile.json`` stores ``priorityObjectives`` as stringified
    objective numbers (p0 ``map_priority_objectives`` → ``[str(n), …]``). Parse
    them back to ints, and also accept objective *labels* defensively. An
    absent/empty profile yields an empty set (clean no-op)."""
    tp = target_profile or {}
    if not isinstance(tp, dict):
        return set()
    nums: set[int] = set()
    for raw in tp.get("priorityObjectives") or []:
        s = str(raw).strip().lower()
        if not s:
            continue
        if s.isdigit():
            n = int(s)
            if 1 <= n <= len(_OBJECTIVES):
                nums.add(n)
            continue
        for num, label in _OBJECTIVES:
            if s == label or s in label or label in s:
                nums.add(num)
    return nums


def generate_attack_checklist(
    attack_surface: dict | None = None,
    threat_model: dict | None = None,
    target_profile: dict | None = None,
    triage: dict | None = None,
    phase3_synthesis: dict | None = None,
    *,
    objective_answers: dict | None = None,
) -> list[AttackChecklistItem]:
    """4B.6 — Generate 12-objective × topRiskContracts checklist.

    When *phase3_synthesis* is provided ``_infer_relevant_objectives`` reads
    synthesis signals (custodyLeadCrossRef, reviewPriorityQueue,
    unvalidatedHypotheses) instead of raw triage leads.

    The *target_profile*'s ``priorityObjectives`` shape the checklist (#1274):
    an objective the profile prioritises is always marked relevant and annotated,
    even when threat-model/triage signals would leave it out — this is the
    protocol-type focus the target-profile exists to provide.

    *objective_answers* (``{contract: {objective label: JevAnswer}}``) are
    4.4's twelve Nouls per contract. The keyword map flips to all-True when
    nothing fires, so an unrecognised contract got every objective and
    flooded the proposal list; an answered objective is relevant only above
    the threshold, which removes that fallback, and the keyword verdict stays
    beside it as ``heuristicValue``. (#3873)
    """
    priority_objs = _priority_objective_nums(target_profile)
    checklist: list[AttackChecklistItem] = []

    for name in _checklist_contracts(attack_surface):
        relevant_objs = _infer_relevant_objectives(
            name, threat_model, triage, phase3_synthesis=phase3_synthesis,
        )
        answers = (objective_answers or {}).get(name)
        for obj_num, obj_label in _OBJECTIVES:
            is_priority = obj_num in priority_objs
            base_relevant = obj_num in relevant_objs if relevant_objs else True
            rec: dict = {}
            if answers:
                base_relevant, rec = jev_review.apply_objective_answer(
                    base_relevant, answers.get(obj_label))
            checklist.append(AttackChecklistItem(
                contract=name,
                objective=obj_num,
                objectiveLabel=obj_label,
                relevant=base_relevant or is_priority,
                notes="target-profile priority objective" if is_priority else "",
                jev=rec,
            ))

    _log(f"generated attack checklist: {len(checklist)} items")
    return checklist


def _checklist_contracts(attack_surface: dict | None) -> list[str]:
    """The contract names 4B.6 builds a checklist for, in order."""
    _atk = attack_surface or {}
    names = []
    for contract in _atk.get("topRiskContracts") or _atk.get("attackSurface") or []:
        # Support both {name:...} and {target:...} shapes
        if isinstance(contract, dict):
            names.append(contract.get("name") or contract.get("target") or str(contract))
        else:
            names.append(str(contract))
    return names


_FUND_MOVE_RE = re.compile(
    r"\b(?:transfer|transferFrom|safeTransfer|safeTransferFrom|_mint|_burn|mint|burn)\s*\("
    r"|\.call\s*\{\s*value",
)


def _jev_objective_answers(repo: Path, attack_surface: dict | None, scope: dict | None,
                           js) -> dict:
    """Ask 4.4's twelve Nouls per checklist contract. (#3873)"""
    from audit_core.jev_state import functions
    from audit_core.phases.p1_fingerprinting.skeleton import skeletonize
    from audit_core.redact import redact

    names = list(dict.fromkeys(_checklist_contracts(attack_surface)))
    candidates = _source_candidates(repo, False, scope)
    items, keys = [], []
    for name in names:
        files = _contract_files(repo, name, False, scope, candidates)
        if not files:
            continue
        try:
            text = files[0].read_text(errors="replace")
        except OSError:
            continue
        skel = str(redact(skeletonize(text, files[0].suffix or ".sol")))
        bodies = [str(redact(text[f["start"]:f["end"]])) for f in functions(text)
                  if _FUND_MOVE_RE.search(text[f["start"]:f["end"]])]
        state, qs = jev_review.objective_request(name, skel, bodies)
        if not jev_review.fits(state):
            state, qs = jev_review.objective_request(name, skel, [])
        items.append((state, qs))
        keys.append(name)
    results = js.ask_many(items, consumers=[
        jev_review.consumer("review-workspace.json", f"attackChecklist[{n}]") for n in keys])
    return {n: r.answers for n, r in zip(keys, results, strict=True) if r.answers}


# ── 4B.7  Off-Chain Actor Mapping ───────────────────────────────────────

_OFFCHAIN_PATTERNS: list[tuple[str, str]] = [
    (r"\bkeeper\b", "keeper"),
    (r"\brelayer\b", "relayer"),
    (r"\bsigner\b", "signer"),
    # 4B.7 signature-verification verbs imply an off-chain signer whose key
    # material must be assumed compromisable (ecrecover / ERC-1271 / EIP-712).
    (r"\becrecover\b|ECDSA\.recover|isValidSignature|EIP-?712", "signer"),
    # operator / executor / resolver: privileged control-plane actors
    # (doc 4B.7, 11.2).  Keyed on a *control site*, not on any occurrence of the
    # word. The old `(?<!address )(?:operator|…)` had no word boundaries and one
    # fixed-width lookbehind, so it only ever suppressed the bare `address
    # operator` parameter: on a stock ERC-721/1155 the `ApprovalForAll` event's
    # `address indexed operator`, the `_operatorApprovals` mapping and its
    # indexing expressions, and every `@param operator` NatSpec line each
    # fabricated an off-chain-actor row carrying the "privileged control-plane
    # actor; bound/timelock setters" trust assumption — wrong for a
    # user-delegated NFT approval, and emitted once per occurrence. Match
    # instead the four shapes only a real control plane has: an
    # `onlyOperator`-style gate, an `msg.sender == operator` check, a declared
    # `address … operator` state variable, and an `operator = …` assignment.
    # (#2446, #2448)
    (
        r"\bonly(?:operator|executor|resolver)\w*\b"
        r"|msg\.sender\s*[!=]=\s*\w*(?:operator|executor|resolver)\w*\b"
        r"|\b\w*(?:operator|executor|resolver)\w*\s*[!=]=\s*msg\.sender\b"
        r"|\baddress\s+(?:public\s+|private\s+|internal\s+|immutable\s+"
        r"|constant\s+|payable\s+)*(?:operator|executor|resolver)\w*\s*[;=]"
        r"|^\s*(?:operator|executor|resolver)\w*\s*=[^=]",
        "operator",
    ),
    (r"\boracle\b.*\bupdate\b|\bupdate\b.*\boracle\b", "oracle-updater"),
    # 4B.7 oracle-push verbs: a push-based updater even when the literal word
    # "oracle" is absent (Chainlink-style submitAnswer/latestAnswer feeds).
    (r"updatePrice|setPrice|reportPrice|submitAnswer|latestAnswer", "oracle-updater"),
    (r"\bbackend\b|\boffchain\b|\boff-chain\b", "backend"),
    (r"\bbot\b", "keeper"),
    (r"\bautomation\b|\bautomate\b", "keeper"),
]

# Soroban-specific off-chain role patterns (added to EVM patterns for .rs scans)
_RS_OFFCHAIN_PATTERNS: list[tuple[str, str]] = [
    (r"\boracle\b", "oracle-updater"),
    (r"\bsequencer\b", "sequencer"),
    (r"\brelayer\b|\bbridge\b", "relayer"),
    (r"\badmin\b|\bowner\b|\bauthority\b", "admin"),
    (r"\bkeeper\b|\bautomation\b", "keeper"),
    (r"\bwatcher\b|\bguardian\b", "watcher"),
]

# Default trust assumptions per off-chain role.  These are conservative —
# an auditor can override them during 4C review.
_DEFAULT_TRUST: dict[str, str] = {
    "keeper": "assumed honest but non-privileged; may be MEV-frontrun or delayed",
    "relayer": "untrusted relay; verify signatures on-chain, check replay/expiry",
    "signer": "semi-trusted; assume key compromise is possible",
    "oracle-updater": "trusted for liveness, untrusted for value; validate bounds on-chain",
    "operator": "privileged control-plane actor; bound/timelock setters and check liveness fallback if the operator disappears",
    "backend": "untrusted; all backend inputs must be verifiable on-chain",
    "sequencer": "trusted for ordering; validate inclusion proofs on-chain",
    "admin": "semi-trusted; require_auth must gate all admin entry points",
    "watcher": "untrusted observer; any on-chain reaction must be self-contained",
}

# Map a control-plane actor *name* onto an off-chain role (4B.7, #1274). The p1
# ``actors.json`` scan already names actors after their role
# (keeper/operator/relayer/oracle/admin/…), so a substring match on the name is
# both precise and enough to route each declared actor to the same role bucket
# the source scan emits. More-specific keywords come first.
_ACTOR_ROLE_KEYWORDS: list[tuple[str, str]] = [
    ("sequencer", "sequencer"),
    ("keeper", "keeper"),
    ("automation", "keeper"),
    ("bot", "keeper"),
    ("relayer", "relayer"),
    ("relay", "relayer"),
    ("oracle", "oracle-updater"),
    ("operator", "operator"),
    ("executor", "operator"),
    ("resolver", "operator"),
    ("signer", "signer"),
    ("backend", "backend"),
    ("offchain", "backend"),
    ("off-chain", "backend"),
    ("watcher", "watcher"),
    ("guardian", "watcher"),
    ("admin", "admin"),
    ("owner", "admin"),
    ("authority", "admin"),
    ("governor", "admin"),
    ("governance", "admin"),
]


def _actor_offchain_role(name: str) -> str:
    """Off-chain role for a control-plane actor *name*, or "" if none fits."""
    n = name.lower()
    for keyword, role in _ACTOR_ROLE_KEYWORDS:
        if keyword in n:
            return role
    return ""


def _actors_to_offchain_entries(actors: dict | None) -> list[OffChainActorEntry]:
    """Fold explicitly-declared control-plane actors (``actors.json``) into the
    off-chain-actor map (4B.7, #1274).

    The p1 control-plane scan enumerates trust-boundary actors (keeper, relayer,
    oracle-updater, operator, admin, …). A pure source scan misses those that
    are declared in scope/docs but not named literally in code, so their trust
    dependency never reaches the review workspace. Each actor whose name denotes
    an off-chain role becomes an entry carrying the artifact provenance and the
    actor's declared trust level. Degrades to ``[]`` when actors.json is absent.
    """
    if not isinstance(actors, dict):
        return []
    entries: list[OffChainActorEntry] = []
    seen: set[tuple[str, str]] = set()
    for actor in actors.get("actors") or []:
        if not isinstance(actor, dict):
            continue
        name = str(actor.get("name", "")).strip()
        if not name:
            continue
        role = _actor_offchain_role(name)
        if not role:
            continue
        key = (role, name.lower())
        if key in seen:
            continue
        seen.add(key)
        trust_level = str(actor.get("trustLevel", "")).strip()
        powers = actor.get("powers")
        detail = f"trustLevel={trust_level or 'unspecified'}"
        if isinstance(powers, list) and powers:
            detail += f", powers={len(powers)}"
        entries.append(OffChainActorEntry(
            role=role,
            file="actors.json",
            line=0,
            pattern=f"{name} ({detail})",
            trustAssumption=_DEFAULT_TRUST.get(role, ""),
        ))
    return entries


def map_offchain_actors(
    repo: Path,
    actors: dict | None = None,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[OffChainActorEntry]:
    """4B.7 — Extract keeper/signer/relayer/oracle patterns from source.

    For Soroban repos scans ``.rs`` files using Soroban-specific role
    patterns.  For EVM repos scans ``.sol`` files. Explicitly-declared actors
    from ``actors.json`` are folded in first so control-plane trust
    dependencies reach the workspace even when the source scan misses them
    (#1274).
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    entries: list[OffChainActorEntry] = _actors_to_offchain_entries(actors)

    if is_soroban:
        compiled = [(re.compile(p, re.IGNORECASE), role) for p, role in _RS_OFFCHAIN_PATTERNS]
        for rs in _rs_source_files(repo):
            try:
                text = rs.read_text(errors="replace")
            except OSError:
                continue
            try:
                rel = str(rs.relative_to(repo))
            except ValueError:
                rel = rs.name
            for i, line in enumerate(text.splitlines(), 1):
                for regex, role in compiled:
                    if regex.search(line):
                        entries.append(OffChainActorEntry(
                            role=role,
                            file=rel,
                            line=i,
                            pattern=line.strip(),
                            trustAssumption=_DEFAULT_TRUST.get(role, ""),
                        ))
                        break
        _log(f"found {len(entries)} off-chain actor references (Soroban)")
        return entries

    compiled_sol = [(re.compile(p, re.IGNORECASE), role) for p, role in _OFFCHAIN_PATTERNS]

    for sol in _sol_files(repo, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name

        for i, line in enumerate(text.splitlines(), 1):
            for regex, role in compiled_sol:
                if regex.search(line):
                    entries.append(OffChainActorEntry(
                        role=role,
                        file=rel,
                        line=i,
                        pattern=line.strip(),
                        trustAssumption=_DEFAULT_TRUST.get(role, ""),
                    ))
                    break  # one match per line

    _log(f"found {len(entries)} off-chain actor references")
    return entries


# ── 4B.8  Cross-Contract Accounting ─────────────────────────────────────

_TRANSFER_RE = re.compile(
    r"\b(transfer|transferFrom|safeTransfer|safeTransferFrom)\s*\(",
    re.IGNORECASE,
)
_MINT_BURN_RE = re.compile(r"\b(mint|burn|_mint|_burn)\s*\(", re.IGNORECASE)
# Anchored to a real callback definition/call (each token is followed by ``(``)
# so a bare prose/comment mention of ``receive``/``fallback`` — e.g.
# ``// funds we receive from …`` — no longer matches. Callers additionally strip
# comments before searching.
_CALLBACK_RE = re.compile(
    r"\b(?:onFlashLoan|onERC721Received|onERC1155Received|tokensReceived"
    r"|uniswapV3\w*Callback|pancakeV3\w*Callback|fallback|receive)\s*\(",
    re.IGNORECASE,
)
_SOROBAN_TRANSFER_RE = re.compile(
    r"(token::Client|StellarAssetClient).*\.(transfer|mint|burn|invoke_contract)"
    r"|\.(?:transfer|mint|burn)\s*\(",
)

# A Rust ``fn`` definition, for the Soroban arm of :func:`_function_line_index`.
_RS_FN_SIG_RE = re.compile(r"\bfn\s+(\w+)\s*\(")


def _function_line_index(text: str, is_soroban: bool) -> dict[int, str]:
    """Map each 1-based line of *text* to the name of the function enclosing it.

    ``TokenFlowEdge.function`` was hardcoded to ``""`` at all three construction
    sites, so the cross-contract token-flow map recorded the file and line of
    every transfer but never its call site — the one field that takes a reviewer
    from "this chain leaks value" to "review ``withdraw``", and the field the
    artifact contract declares. Resolve it by brace depth over comment- and
    string-blanked source, the same way :func:`_function_extent` does, so a
    ``{`` inside a string literal cannot close a function early and run the
    following transfers into the wrong name. Lines outside any function (state
    variables, events) are simply absent from the index. (#2444)
    """
    code_lines = strip_noncode(text).splitlines()
    sig_re = _RS_FN_SIG_RE if is_soroban else _FUNC_SIG_RE
    index: dict[int, str] = {}
    i = 0
    total = len(code_lines)
    while i < total:
        m = sig_re.search(code_lines[i])
        if not m:
            i += 1
            continue
        name = m.group(1)
        depth = 0
        started = False
        j = i
        while j < total:
            index[j + 1] = name
            depth += code_lines[j].count("{") - code_lines[j].count("}")
            if "{" in code_lines[j]:
                started = True
            if started and depth <= 0:
                break
            # Bodyless declaration (interface/abstract/trait): stop at its
            # terminator so the index never runs into the next function.
            if not started and ";" in code_lines[j]:
                break
            j += 1
        i = j + 1
    return index

# Accounting variable names that indicate cross-contract invariant relationships
_INVARIANT_PAIRS = [
    ("totalAssets", "balanceOf", "must-not-exceed"),
    ("totalSupply", "totalAssets", "derived-from"),
    ("totalAssets", "totalAssets", "must-equal"),
    ("totalSupply", "totalSupply", "must-equal"),
    ("balance", "total_supply", "must-not-exceed"),
    ("total_assets", "balance", "must-not-exceed"),
]


def _scan_file_for_transfers(
    fpath: Path,
    repo: Path,
    is_soroban: bool,
) -> list[TokenFlowEdge]:
    """Scan a single source file for token transfer sites."""
    try:
        text = fpath.read_text(errors="replace")
    except OSError:
        return []

    try:
        rel = str(fpath.relative_to(repo))
    except ValueError:
        rel = fpath.name

    contract = fpath.stem
    edges: list[TokenFlowEdge] = []
    func_at = _function_line_index(text, is_soroban)

    for i, line in enumerate(text.splitlines(), 1):
        if is_soroban:
            m = _SOROBAN_TRANSFER_RE.search(line)
            if m:
                # group(2) from first alternative, or extract from method call
                ttype = m.group(2) if m.group(2) else ""
                if not ttype:
                    for t in ("transfer", "mint", "burn"):
                        if f".{t}" in line:
                            ttype = t
                            break
                edges.append(TokenFlowEdge(
                    contract=contract,
                    function=func_at.get(i, ""),
                    transferType=ttype,
                    amountTracked="amount" in line.lower(),
                    file=rel,
                    line=i,
                ))
            continue

        mt = _TRANSFER_RE.search(line)
        if mt:
            edges.append(TokenFlowEdge(
                contract=contract,
                function=func_at.get(i, ""),
                transferType=mt.group(1),
                amountTracked="amount" in line.lower() or "value" in line.lower(),
                file=rel,
                line=i,
            ))
        mm = _MINT_BURN_RE.search(line)
        if mm:
            edges.append(TokenFlowEdge(
                contract=contract,
                function=func_at.get(i, ""),
                transferType=mm.group(1).lstrip("_"),
                amountTracked="amount" in line.lower(),
                file=rel,
                line=i,
            ))

    return edges


# A stem that is the contract's name plus one of these conventional suffixes is
# still an implementation *of* that contract, so the substring fallback in
# :func:`_contract_files` keeps it. Anything else that merely contains the name
# is a different contract. (#2450)
_IMPL_SUFFIX_RE = r"(?:impl(?:ementation)?|logic|base|core|upgradeable|v\d+)?"


def _source_candidates(
    repo: Path,
    is_soroban: bool,
    scope: dict | None = None,
) -> list[Path]:
    """The source listing :func:`_contract_files` resolves contract names from.

    Built once per pass and threaded in, rather than re-walked per contract per
    chain. (#2450)
    """
    if is_soroban:
        return [
            p for p in sorted(repo.rglob("*.rs"))
            if "target" not in p.parts
            and not any(seg in p.parts for seg in ("tests", "test"))
        ]
    return _sol_files(repo, scope)


def _contract_files(
    repo: Path,
    contract_name: str,
    is_soroban: bool,
    scope: dict | None = None,
    candidates: list[Path] | None = None,
) -> list[Path]:
    """Find source files matching a contract name, excluding test/mock/build
    files so a ``MockVault.sol`` isn't picked up as an implementation of
    ``Vault`` by the substring match.

    The ``.sol`` arm goes through the shared :func:`_sol_files` gather, so 4B.8
    resolves contracts from exactly the file set 4B.1/4B.3/4B.7 scanned — the
    two halves of the module used to disagree, 4B.8 walking the repo while the
    others globbed four root directories. (#2376)

    *candidates* lets a caller resolving many contracts pass the source listing
    in once instead of re-walking the whole tree per contract per chain. (#2450)
    """
    if candidates is None:
        candidates = _source_candidates(repo, is_soroban, scope)

    lc = contract_name.lower()
    # The substring fallback is bounded to the contract's own name plus a
    # conventional implementation suffix. An unbounded `lc in stem` credited
    # every sibling merely *containing* the name — `Vault` picking up
    # `VaultRouterHelper.sol`, `C1` picking up `C10`/`C100`/`C101` — so those
    # files' transfer edges landed in the chain's `tokenTransfers` and could
    # flip its `conservationStatus`. The `I<Name>` interface companion falls out
    # of the same rule: an interface's bodyless `function transfer(...)
    # external;` was accepted as a real transfer edge, flipping a conservation
    # violation to "verified". (#2450, #2355)
    impl_re = re.compile(rf"{re.escape(lc)}{_IMPL_SUFFIX_RE}")
    exact: list[Path] = []
    fuzzy: list[Path] = []
    for p in candidates:
        stem = p.stem.lower()
        if stem == lc:
            exact.append(p)
        elif impl_re.fullmatch(stem):
            fuzzy.append(p)
    # Exact stem wins outright. The substring arm used to attribute a sibling's
    # file to the queried contract — `Vault` picking up `VaultFactory.sol`
    # (Pool/PoolManager, Token/TokenVault, Bridge/BridgeAdapter) — so a
    # transfer-free contract was silently credited with its neighbour's
    # transfers and the chain reported "verified"/"low". Fall back to substring
    # only when nothing matches exactly. (#2357, #2355)
    return exact or fuzzy


def _pass1_token_flow_conservation(
    repo: Path,
    chains: list[dict],
    is_soroban: bool,
    scope: dict | None = None,
) -> list[CrossContractAccountingFlow]:
    """Pass 1: Check token flow conservation across cross-contract chains."""
    flows: list[CrossContractAccountingFlow] = []
    candidates = _source_candidates(repo, is_soroban, scope)

    for chain in chains:
        # A malformed/null chain entry (or null contractsCrossed) must not abort
        # the run — skip non-dicts and coerce the lists.
        if not isinstance(chain, dict):
            continue
        path = _as_list(chain.get("path"))
        contracts = [c for c in _as_list(chain.get("contractsCrossed")) if isinstance(c, str)]
        if len(contracts) < 2:
            continue

        all_edges: list[TokenFlowEdge] = []
        contracts_with_transfers: set[str] = set()

        seen_edges: set[tuple] = set()
        for cname in contracts:
            for fpath in _contract_files(
                    repo, cname, is_soroban, scope, candidates):
                edges = _scan_file_for_transfers(fpath, repo, is_soroban)
                for e in edges:
                    key = (e.file, e.line, e.transferType)
                    if key in seen_edges:
                        continue  # the same file reached via two names (#2357)
                    seen_edges.add(key)
                    all_edges.append(e)
                # Credit the *producing file*, not the queried name: a fuzzy
                # match used to mark a transfer-free contract as having
                # transfers, so the "transfer at some but not all contracts"
                # rule never fired. (#2357)
                if edges and fpath.stem.lower() == cname.lower():
                    contracts_with_transfers.add(cname)

        # Determine conservation status. Compare transferType case-insensitively:
        # ``_TRANSFER_RE``/``_MINT_BURN_RE`` are IGNORECASE but keep the captured
        # type's source case, so ``emit Transfer(...)`` / ``emit Burn(...)``
        # yield "Transfer"/"Burn" which would otherwise miss these lowercase
        # membership tests and be silently dropped.
        has_mint = any((e.transferType or "").lower() in ("mint", "burn") for e in all_edges)
        has_transfer = any(
            (e.transferType or "").lower()
            in ("transfer", "transferfrom", "safetransfer", "safetransferfrom")
            for e in all_edges
        )
        untracked = any(not e.amountTracked for e in all_edges)

        if not all_edges:
            status = "unverified"
            risk = "low"
            note = "No token transfer sites found in chain"
        elif contracts_with_transfers != set(contracts) and len(contracts) > 1:
            status = "suspicious"
            risk = "high"
            # Sorted *and* joined, so the note text is byte-identical run to
            # run and reads as prose. A raw set interpolates in hash order,
            # which varies with PYTHONHASHSEED, so two runs over an unchanged
            # repo produced a different review-workspace.json with identical
            # content — an auditor diffing a re-run against the baseline saw
            # phantom churn (#2453). Sorting fixed the order but still
            # interpolated the container, so the note carried Python
            # list-literal syntax (``Transfer at ['Vault'] but not all
            # contracts (['Echo'])``) into review-workspace.json and the
            # rendered markdown, where a reader expects contract names. (#2481)
            present = ", ".join(sorted(contracts_with_transfers))
            missing = ", ".join(sorted(set(contracts) - contracts_with_transfers))
            note = f"Transfer at {present} but not all contracts ({missing})"
        elif has_mint and has_transfer and untracked:
            status = "suspicious"
            risk = "medium"
            note = "Mint/burn with transfers and untracked amounts"
        elif untracked:
            status = "suspicious"
            risk = "medium"
            note = "Untracked amounts in cross-contract transfers"
        else:
            status = "verified"
            risk = "low"
            note = ""

        flows.append(CrossContractAccountingFlow(
            chain=path,
            contracts=contracts,
            tokenTransfers=all_edges,
            conservationStatus=status,
            risk=risk,
            note=note,
        ))

    return flows


def _rounding_by_contract(
    equations: list[AccountingEquation],
) -> dict[str, list[str]]:
    """Per-contract rounding sites, merged across every equation naming it.

    ``AccountingEquation.contract`` is the file *stem*, while the extractor keys
    its equations by relative path — so two in-scope files that share a stem
    (``contracts/v1/Vault.sol`` and ``contracts/v2/Vault.sol``, deliberately
    kept as separate equations) both carry ``contract="Vault"``. Both callers
    used to *assign* into the index, so only the last equation's sites survived
    and ``roundingSites`` undercounted the chain's real rounding surface — a
    two-site contract was reported as one, which is exactly the signal
    compounding-rounding review keys on. Merge instead. (#2451)
    """
    contract_rounding: dict[str, list[str]] = {}
    for eq in equations:
        if eq.suspiciousRounding:
            contract_rounding.setdefault(eq.contract, []).extend(
                eq.suspiciousRounding,
            )
    return contract_rounding


def _pass2_fee_propagation(
    flows: list[CrossContractAccountingFlow],
    equations: list[AccountingEquation],
) -> list[str]:
    """Pass 2: Detect fee stacking and fee-truncation across chains."""
    risks: list[str] = []

    # Build the per-contract fee-variable index over the *distinct* names.
    # `extract_accounting_equations` appends one AccountingVar per matching
    # source line, so a `fee` variable read on three lines of Vault.sol
    # rendered as `feePoints: ["Vault: fee, fee, fee"]` — the same
    # one-record-per-occurrence inflation `_pass5_callback_hazards` was fixed
    # for in #2399. A dict keyed by name dedupes while preserving first-seen
    # order, so the fee surface a reviewer reads is the set of fee variables
    # the chain stacks, not how often each is mentioned. (#2458)
    contract_fees: dict[str, dict[str, None]] = {}
    for eq in equations:
        for v in eq.variables:
            if v.role == "fee-reward":
                contract_fees.setdefault(eq.contract, {})[v.name] = None

    # Hoisted out of the per-flow loop, where it was rebuilt from scratch on
    # every iteration, and merged rather than assigned — see
    # :func:`_pass3_rounding_propagation` for why. (#2451)
    contract_rounding = _rounding_by_contract(equations)

    for flow in flows:
        fee_contracts = [c for c in flow.contracts if c in contract_fees]
        if len(fee_contracts) >= 2:
            risks.append(
                f"fee-stacking: {fee_contracts} independently take fees on chain "
                f"{' to '.join(flow.contracts)}"
            )
            flow.feePoints = [
                f"{c}: {', '.join(contract_fees[c])}" for c in fee_contracts
            ]
            if flow.risk == "low":
                flow.risk = "medium"

        # Fee + rounding at same contract
        for c in fee_contracts:
            if c in contract_rounding:
                risks.append(
                    f"fee-truncation: {c} takes fee and has rounding "
                    f"({len(contract_rounding[c])} sites)"
                )

    return risks


def _pass3_rounding_propagation(
    flows: list[CrossContractAccountingFlow],
    equations: list[AccountingEquation],
) -> list[str]:
    """Pass 3: Detect compounding rounding across chains."""
    risks: list[str] = []

    contract_rounding = _rounding_by_contract(equations)

    for flow in flows:
        rounding_contracts = [c for c in flow.contracts if c in contract_rounding]
        if len(rounding_contracts) >= 2:
            risks.append(
                f"compounding-rounding: {rounding_contracts} both have rounding "
                f"on chain {' to '.join(flow.contracts)}"
            )
            flow.roundingSites = [
                f"{c}: {len(contract_rounding[c])} sites" for c in rounding_contracts
            ]
            if flow.risk == "low":
                flow.risk = "medium"

    return risks


def _pass4_invariant_linking(
    equations: list[AccountingEquation],
    chains: list[dict],
) -> list[CrossContractInvariantLink]:
    """Pass 4: Link cross-contract accounting invariants."""
    links: list[CrossContractInvariantLink] = []

    # Build per-contract variable name → role index
    contract_vars: dict[str, dict[str, str]] = {}
    for eq in equations:
        for v in eq.variables:
            contract_vars.setdefault(eq.contract, {})[v.name] = v.role

    # Extract all contract pairs from chains
    chain_pairs: set[tuple[str, str]] = set()
    for chain in chains:
        if not isinstance(chain, dict):
            continue
        contracts = [c for c in _as_list(chain.get("contractsCrossed")) if isinstance(c, str)]
        for i in range(len(contracts)):
            for j in range(i + 1, len(contracts)):
                # Both orientations. Three of the six `_INVARIANT_PAIRS`
                # relations are asymmetric, so enumerating each pair only in the
                # order graph-analysis happened to list it in `contractsCrossed`
                # made a link such as `totalSupply derived-from totalAssets`
                # depend on traversal order rather than on the code — the core
                # share-price invariant between a share token and an asset vault
                # was silently absent whenever the vault was listed first. The
                # `ca != cb` guard and the relationship-aware dedup below already
                # handle the rest. (#2396)
                chain_pairs.add((contracts[i], contracts[j]))
                chain_pairs.add((contracts[j], contracts[i]))

    # Sorted, so the emitted link order is stable run to run: a set of tuples
    # iterates in hash order, which varies with PYTHONHASHSEED. (#2396)
    for ca, cb in sorted(chain_pairs):
        vars_a = contract_vars.get(ca, {})
        vars_b = contract_vars.get(cb, {})
        if not vars_a or not vars_b:
            continue

        for va, role_a in vars_a.items():
            for vb, role_b in vars_b.items():
                for pa, pb, rel in _INVARIANT_PAIRS:
                    if (
                        (pa.lower() in va.lower() or pa == role_a)
                        and (pb.lower() in vb.lower() or pb == role_b)
                        and ca != cb
                    ):
                        links.append(CrossContractInvariantLink(
                            contractA=ca,
                            contractB=cb,
                            variableA=va,
                            variableB=vb,
                            relationship=rel,
                            verified=False,
                            note=f"auto-detected from {role_a} and {role_b}",
                        ))

    # Deduplicate by (contractA, contractB, variableA, variableB, relationship).
    # The relationship is part of the key so two *distinct* relationships between
    # the same variable pair are both kept (the second was previously dropped).
    seen: set[tuple[str, str, str, str, str]] = set()
    unique: list[CrossContractInvariantLink] = []
    for link in links:
        key = (
            link.contractA, link.contractB,
            link.variableA, link.variableB, link.relationship,
        )
        if key not in seen:
            seen.add(key)
            unique.append(link)

    return unique


def _pass5_callback_hazards(
    repo: Path,
    chains: list[dict],
    equations: list[AccountingEquation],
    is_soroban: bool,
    scope: dict | None = None,
    *,
    callback_answers: dict | None = None,
    suppressed: list | None = None,
) -> list[CallbackAccountingHazard]:
    """Pass 5: Detect callback accounting hazards in cross-contract chains.

    *callback_answers* (``{(file path, var): JevAnswer}``) are 4.8's "is this
    variable read inside the callback window before it is updated?" Nouls.
    The heuristic fires on ``var in text`` anywhere in the file; an answered
    pair fires only above the threshold, and a hazard the model suppressed is
    appended to *suppressed* with its ``heuristicValue`` rather than
    vanishing. (#3889)
    """
    hazards: list[CallbackAccountingHazard] = []
    for path, cname, fpath, var, has_callback in _pass5_sites(
            repo, chains, equations, is_soroban, scope):
        ans = (callback_answers or {}).get((str(fpath), var))
        rec: dict = {}
        if ans is not None:
            rec = {"staleRead": {"probability": round(float(ans.value), 4),
                                 **ans.provenance(), "heuristicValue": True}}
            if not ans.holds(jev_review.CALLBACK_READ_TAU):
                if suppressed is not None:
                    suppressed.append({"chain": [str(p) for p in path], "contract": cname,
                                       "staleVariable": var, **rec})
                continue
        hazards.append(CallbackAccountingHazard(
            chain=path,
            callbackPoint=cname,
            staleVariable=var,
            contract=cname,
            risk="high" if has_callback else "medium",
            note=(
                f"Accounting var '{var}' read in contract with "
                f"callback pattern; may be stale during re-entry"
            ),
            jev=rec,
        ))
    return hazards


def _pass5_sites(
    repo: Path,
    chains: list[dict],
    equations: list[AccountingEquation],
    is_soroban: bool,
    scope: dict | None = None,
):
    """Every (chain, contract, file, var) pair pass 5's heuristic fires on.

    Yields ``(path, contract, file path, var, chain hasCallback)`` in the order
    pass 5 emits hazards. Split out so the typed-model shell asks about exactly
    these pairs. (#3889)
    """
    # Collect the *distinct* accounting variable names per contract.
    # `extract_accounting_equations` appends one AccountingVar per matching
    # source line, so indexing them as a plain list emitted one byte-identical
    # hazard per occurrence — 206 records for 6 distinct hazards in the reported
    # repro, and nothing dedups them before `review-workspace.json`. No
    # downstream phase drew a wrong conclusion from the copies; the cost was
    # artifact bloat and reviewer noise. (#2399)
    contract_acct_vars: dict[str, dict[str, None]] = {}
    for eq in equations:
        for v in eq.variables:
            contract_acct_vars.setdefault(eq.contract, {})[v.name] = None

    # A contract reached via several files (`_contract_files` can return more
    # than one) would otherwise re-emit the same hazard per file. (#2399)
    seen_hazards: set[tuple] = set()
    candidates = _source_candidates(repo, is_soroban, scope)

    for chain in chains:
        if not isinstance(chain, dict):
            continue
        path = _as_list(chain.get("path"))
        contracts = [c for c in _as_list(chain.get("contractsCrossed")) if isinstance(c, str)]
        has_callback = bool(chain.get("hasCallback", False))

        if len(contracts) < 2:
            continue

        # Check each contract in the chain for callback patterns
        for cname in contracts:
            acct_vars = list(contract_acct_vars.get(cname, {}))
            if not acct_vars:
                continue

            for fpath in _contract_files(
                    repo, cname, is_soroban, scope, candidates):
                try:
                    text = fpath.read_text(errors="replace")
                except OSError:
                    continue

                # Strip comments so a prose "receive"/"fallback" mention can't
                # falsely register a callback pattern.
                has_cb = bool(_CALLBACK_RE.search(_strip_comments(text)))
                if has_callback or has_cb:
                    for var in acct_vars:
                        if var in text:
                            key = (tuple(str(p) for p in path), cname, var)
                            if key in seen_hazards:
                                continue
                            seen_hazards.add(key)
                            yield path, cname, fpath, var, has_callback


def _jev_callback_answers(repo: Path, chains: list, equations: list[AccountingEquation],
                          scope: dict | None, js) -> dict:
    """Ask 4.8's pass-5 Nouls, every variable of one file in one request. (#3889)"""
    from audit_core.jev_state import functions
    from audit_core.redact import redact

    per_file: dict[str, tuple[Path, list[str]]] = {}
    for _path, _cname, fpath, var, _cb in _pass5_sites(repo, chains, equations, False, scope):
        entry = per_file.setdefault(str(fpath), (fpath, []))
        if var not in entry[1]:
            entry[1].append(var)
    items, keys = [], []
    for key, (fpath, variables) in per_file.items():
        try:
            text = fpath.read_text(errors="replace")
        except OSError:
            continue
        bodies = []
        for f in functions(text):
            src = text[f["start"]:f["end"]]
            if _CALLBACK_RE.search(src) or any(re.search(rf"\b{re.escape(v)}\b", src)
                                                for v in variables):
                bodies.append(str(redact(src)))
        try:
            rel = str(fpath.relative_to(repo))
        except ValueError:
            rel = fpath.name
        state = {"file": rel, "variables": variables, "functions": bodies}
        if not jev_review.fits(state):
            continue
        items.append((state, {f"var:{v}": jev_review.callback_question(v) for v in variables}))
        keys.append((key, variables))
    results = js.ask_many(items, consumers=[
        jev_review.consumer("review-workspace.json", "crossContractAccounting.callbackHazards")
    ] * len(items))
    out: dict = {}
    for (key, variables), res in zip(keys, results, strict=True):
        for v in variables:
            ans = res.get(f"var:{v}")
            if ans is not None:
                out[(key, v)] = ans
    return out


def _flow_key(flow: CrossContractAccountingFlow) -> tuple:
    return (tuple(str(p) for p in flow.chain), tuple(flow.contracts))


def _jev_flow_answers(repo: Path, chains: list, equations: list[AccountingEquation],
                      scope: dict | None, js) -> dict:
    """Ask 4.8's pass-1 status Choice and risk Score, one request per flow. (#3889)"""
    from dataclasses import asdict

    from audit_core.jev_state import function_state

    roles: dict[str, dict[str, str]] = {}
    for eq in equations:
        for v in eq.variables:
            if v.role:
                roles.setdefault(eq.contract, {})[v.name] = v.role
    items, keys = [], []
    for flow in _pass1_token_flow_conservation(repo, chains, False, scope):
        bodies: dict[tuple[str, str], str] = {}
        for e in flow.tokenTransfers:
            if (e.file, e.function) in bodies or not e.function:
                continue
            st = function_state(repo, e.file, e.line)
            if not st.get("skippedReason"):
                bodies[(e.file, e.function)] = st.get("function", "")
        state = {
            "chain": [str(p) for p in flow.chain],
            "contracts": flow.contracts,
            "transfers": [asdict(e) for e in flow.tokenTransfers],
            "functions": list(bodies.values()),
            "accountingRoles": {c: roles[c] for c in flow.contracts if c in roles},
        }
        if not jev_review.fits(state):
            state["functions"] = []
        items.append((state, {"status": jev_review.CONSERVATION_STATUS,
                              "risk": jev_review.FLOW_RISK}))
        keys.append(_flow_key(flow))
    results = js.ask_many(items, consumers=[
        jev_review.consumer("review-workspace.json", "crossContractAccounting.flows")
    ] * len(items))
    return {k: r.answers for k, r in zip(keys, results, strict=True) if r.answers}


def _chains_of(graph_analysis: dict | None) -> list:
    """The cross-contract chains 4B.8 reads from graph-analysis.json."""
    ga = graph_analysis if isinstance(graph_analysis, dict) else {}
    # graph-analysis.json nests chains under callGraph; accept flat dict too.
    # Coerce null/non-dict shapes so a malformed artifact can't abort the run.
    cg = ga.get("callGraph")
    cg = cg if isinstance(cg, dict) else {}
    chains: list = _as_list(cg.get("crossContractChains"))
    if not chains:
        chains = _as_list(ga.get("crossContractChains"))
    return chains


def _pass6_cross_chain_message_accounting(
    flows: list[CrossContractAccountingFlow],
    equations: list[AccountingEquation],
    code_scan: dict,
) -> list[str]:
    """Pass 6: Check cross-chain message endpoints for accounting coverage.

    Uses code-scan data (``messagePatterns``, ``bugCandidates``) to:
      a) Identify sender/receiver contracts and check if they appear in
         accounting equations (missing coverage → risk).
      b) Escalate flow risk when a flow contract has a scanner bug
         (missing peer/nonce check, unsafe decode).
    """
    risks: list[str] = []
    if not isinstance(code_scan, dict) or not code_scan:
        return risks

    patterns = _as_list(code_scan.get("messagePatterns"))
    bug_candidates = _as_list(code_scan.get("bugCandidates"))

    # Build sets of sender/receiver contracts from code-scan
    senders: set[str] = set()
    receivers: set[str] = set()
    for pat in patterns:
        if not isinstance(pat, dict):
            continue
        contract = _as_str(pat.get("contract"))
        if not contract:
            continue
        p = _as_str(pat.get("pattern"))
        if p == "send":
            senders.add(contract)
        elif p == "receive":
            receivers.add(contract)

    # Contracts with accounting equations
    acct_contracts: set[str] = {eq.contract for eq in equations if eq.contract}

    # (a) Sender/receiver without accounting coverage
    msg_contracts = senders | receivers
    uncovered = msg_contracts - acct_contracts
    for c in sorted(uncovered):
        role = []
        if c in senders:
            role.append("sender")
        if c in receivers:
            role.append("receiver")
        risks.append(
            f"cross-chain-{'/'.join(role)}-no-accounting: {c} handles "
            f"cross-chain messages but has no accounting equation"
        )

    # (b) Bug candidates that affect flow contracts → escalate risk
    bug_contracts: dict[str, list[str]] = {}
    for bug in bug_candidates:
        if not isinstance(bug, dict):
            continue
        bc = _as_str(bug.get("contract"))
        cat = _as_str(bug.get("category"))
        if bc and cat:
            bug_contracts.setdefault(bc, []).append(cat)

    for flow in flows:
        for c in flow.contracts:
            if c in bug_contracts:
                cats = bug_contracts[c]
                risks.append(
                    f"flow-with-scanner-bug: contract {c} on accounting flow "
                    f"{' to '.join(flow.contracts)} has scanner findings: "
                    f"{', '.join(cats)}"
                )
                if flow.risk == "low":
                    flow.risk = "medium"
                elif flow.risk == "medium":
                    flow.risk = "high"

    return risks


def _value_flow_custody_contracts(value_flow: dict | None) -> set[str]:
    """Contract-name tokens that p1 value-flow flags as value-custody or
    fee-extraction points (4B.8, #1274).

    ``valueCustody.{direct,external,accountingOnly}`` and
    ``feeExtractionPoints`` are path-keyed strings (e.g. ``"src/Vault.sol:
    feeRate"`` or ``"src/Bridge.sol (bridge custody: lock)"``); reduce each to
    its file stem so it can be matched against the contract names carried on a
    cross-contract flow. Absent/empty value-flow → empty set."""
    vf = value_flow or {}
    if not isinstance(vf, dict):
        return set()
    tokens: set[str] = set()

    def _stem(entry: object) -> None:
        if not isinstance(entry, str):
            return
        head = entry.split(":", 1)[0].split("(", 1)[0].split("→", 1)[0].strip()
        stem = Path(head).stem if head else ""
        if stem:
            tokens.add(stem)

    custody = vf.get("valueCustody")
    if isinstance(custody, dict):
        for key in ("direct", "external", "accountingOnly"):
            for entry in custody.get(key) or []:
                _stem(entry)
    for entry in vf.get("feeExtractionPoints") or []:
        _stem(entry)
    return tokens


def analyze_cross_contract_accounting(
    repo: Path,
    *,
    graph_analysis: dict | None = None,
    accounting_equations: list[AccountingEquation] | None = None,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    fingerprint: dict | None = None,
    code_scan: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
    flow_answers: dict | None = None,
    callback_answers: dict | None = None,
) -> CrossContractAccountingReport:
    """4B.8 — Correlate cross-contract chains with accounting equations.

    Six detection passes:
      1. Token flow conservation across chain boundaries
      2. Fee propagation / fee-stacking detection
      3. Rounding propagation across chains
      4. Cross-contract invariant linking
      5. Callback accounting hazards
      6. Cross-chain message endpoint accounting (when *code_scan* provided)

    When *value_flow* is threaded through, its declared value-custody /
    fee-extraction contracts are cross-referenced onto the analyzed flows so a
    flow crossing a p1-flagged custody point is surfaced as a fee-propagation
    risk and escalated (#1274). Degrades to a no-op without value_flow.

    *flow_answers* (``{flow key: answers}``) and *callback_answers* are 4.8's
    typed answers. Pass 1 read "suspicious" whenever any contract in the chain
    lacked transfers, so a helper that legitimately moves nothing condemned the
    chain; an answered flow takes the model's status (above its threshold) and
    risk, the presence verdict kept beside them. (#3889)
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    chains = _chains_of(graph_analysis)
    equations = accounting_equations or []

    # `CrossContractAccountingReport.notes` was declared and never written, so a
    # 4B.8 that ran on nothing — no graph-analysis chains, no equations — was
    # byte-identical to one that analysed a genuinely conservative protocol.
    # Empty ≠ clean: say which input was missing. (#2442)
    if not chains and not equations:
        _log("no cross-contract chains or accounting equations, skipping 4B.8")
        return CrossContractAccountingReport(
            notes="4B.8 did not run: no cross-contract chains "
                  "(graph-analysis absent or empty) and no accounting equations",
        )

    report_notes: list[str] = []
    if not chains:
        report_notes.append(
            "no cross-contract chains from graph-analysis, so the conservation, "
            "invariant-linking and callback passes had no chain input",
        )
    if not equations:
        report_notes.append(
            "no accounting equations from 4B.1, so the fee and rounding "
            "propagation passes had nothing to correlate",
        )

    # Pass 1: Token flow conservation
    flows = _pass1_token_flow_conservation(repo, chains, is_soroban, scope)
    for flow in flows:
        answers = (flow_answers or {}).get(_flow_key(flow))
        if answers:
            jev_review.apply_flow_answers(flow, answers)

    # Pass 2: Fee propagation
    fee_risks = _pass2_fee_propagation(flows, equations)

    # Cross-reference p1 value-flow custody / fee-extraction points onto the
    # analyzed flows so the reviewer sees where declared value custody sits on a
    # cross-contract chain (#1274). Degrades to a no-op without value_flow.
    vf_custody = _value_flow_custody_contracts(value_flow)
    if vf_custody:
        for flow in flows:
            overlap = [c for c in flow.contracts if c in vf_custody]
            if overlap:
                fee_risks.append(
                    "value-flow custody/fee point on cross-contract chain "
                    f"{' to '.join(flow.contracts)}: {overlap} "
                    "(flagged by p1 value-flow)"
                )
                if flow.risk in ("", "low"):
                    flow.risk = "medium"

    # Pass 3: Rounding propagation
    rounding_risks = _pass3_rounding_propagation(flows, equations)

    # Pass 4: Cross-contract invariant linking
    inv_links = _pass4_invariant_linking(equations, chains)

    # Pass 5: Callback accounting hazards
    suppressed: list[dict] = []
    cb_hazards = _pass5_callback_hazards(
        repo, chains, equations, is_soroban, scope,
        callback_answers=callback_answers, suppressed=suppressed,
    )

    # Pass 6: Cross-chain message endpoint accounting
    cc_msg_risks = _pass6_cross_chain_message_accounting(
        flows, equations, code_scan or {},
    )

    suspicious = sum(1 for f in flows if f.conservationStatus == "suspicious")

    report = CrossContractAccountingReport(
        flows=flows,
        invariantLinks=inv_links,
        callbackHazards=cb_hazards,
        feePropagationRisks=fee_risks,
        roundingPropagationRisks=rounding_risks,
        crossChainMessageRisks=cc_msg_risks,
        totalFlowsAnalyzed=len(flows),
        suspiciousFlows=suspicious,
        notes="; ".join(report_notes),
        jev={"suppressedCallbackHazards": suppressed} if suppressed else {},
    )

    _log(
        f"cross-contract accounting: {len(flows)} flows, "
        f"{suspicious} suspicious, {len(inv_links)} invariant links, "
        f"{len(cb_hazards)} callback hazards"
    )
    return report


# ── orchestrator ────────────────────────────────────────────────────────


def run_semi_automated_review(
    repo: Path,
    *,
    review_prep: dict | None = None,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    provenance: dict | None = None,
    target_profile: dict | None = None,
    threat_model: dict | None = None,
    attack_surface: dict | None = None,
    triage: dict | None = None,
    actors: dict | None = None,
    coverage_analysis: dict | None = None,
    graph_analysis: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    code_scan: dict | None = None,
    phase3_synthesis: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> ReviewWorkspace:
    """Phase 4B — Semi-Automated Review → ReviewWorkspace.

    Runs eight tool-assisted modules before manual code review:
      4B.1 — Accounting Equation Extraction
      4B.2 — Differential Review Prep
      4B.3 — MEV Surface Detection (skipped for Soroban — no mempool)
      4B.4 — Coverage-Gap Aggregation
      4B.5 — Fuzz Scaffold Generation
      4B.6 — Attack Checklist Generation
      4B.7 — Off-Chain Actor Mapping
      4B.8 — Cross-Contract Accounting

    Pass ``fingerprint={"framework": "soroban"}`` to activate Soroban paths
    throughout all sub-modules.
    """
    _log("starting semi-automated review")

    ws = ReviewWorkspace()
    # The typed model (4.2, 4.4-4.8, #3716). `None` without TYPESAFE_API_KEY:
    # then no state is built, no answer map exists, and review-workspace.json
    # is byte-identical. The Soroban paths are not asked about.
    js = jev_review.session_for(output_dir)
    if js is not None and _resolve_is_soroban(fingerprint, environment, scope):
        js = None

    # Degradation ledger. `ReviewWorkspace.notes` was declared and never
    # written, so a run where slither was absent *and* every upstream artifact
    # was missing wrote an all-empty review-workspace.json that a reviewer could
    # not tell apart from "analysed and clean" — the exact confusion
    # `runner.tool_skip_reason` exists to prevent, and neither the CLI nor the
    # MCP wrapper filled it in afterwards. Record the tool that could not run
    # and every input that never arrived. An explicit `null` and an empty dict
    # are both "no signal", so both count as absent. (#2442)
    degraded: list[str] = []
    if not _resolve_is_soroban(fingerprint, environment, scope):
        reason = tool_skip_reason("slither", skip_tools=skip_tools)
        if reason:
            degraded.append(f"4B.5 fuzz scaffolds: {reason}")
    for label, artefact in (
        ("review_prep", review_prep),
        ("threat_model", threat_model),
        ("attack_surface", attack_surface),
        ("coverage_analysis", coverage_analysis),
        ("phase3_synthesis", phase3_synthesis),
        ("graph_analysis", graph_analysis),
    ):
        if not artefact:
            degraded.append(f"upstream artifact absent: {label}")
    ws.notes = "; ".join(degraded)
    if degraded:
        _log(f"degraded: {ws.notes}")

    # 4B.1
    ws.accountingEquations = extract_accounting_equations(
        repo, value_flow=value_flow, invariants=invariants, fingerprint=fingerprint,
        environment=environment, scope=scope,
        role_answers=_jev_role_answers(repo, scope, js) if js is not None else None,
    )

    # 4B.2
    ws.diffTargets = prepare_diff_targets(
        repo, provenance=provenance, target_profile=target_profile,
        output_dir=output_dir,
    )

    # 4B.3
    ws.mevSurfaces = detect_mev_surfaces(
        repo, review_prep=review_prep, fingerprint=fingerprint,
        environment=environment, scope=scope, value_flow=value_flow,
        mev_answers=_jev_mev_answers(repo, scope, js) if js is not None else None,
    )

    # 4B.4
    ws.coverageGaps = aggregate_coverage_gaps(
        triage=triage,
        threat_model=threat_model,
        attack_surface=attack_surface,
        review_prep=review_prep,
        coverage_analysis=coverage_analysis,
        phase3_synthesis=phase3_synthesis,
        cluster_answers=(
            _jev_cluster_answers(repo, triage, threat_model, js)
            if js is not None and not phase3_synthesis else None
        ),
    )

    # 4B.5
    ws.fuzzScaffolds = generate_fuzz_scaffolds(
        repo, invariants=invariants, skip_tools=skip_tools, fingerprint=fingerprint,
        environment=environment, scope=scope, output_dir=output_dir,
    )

    # 4B.6
    ws.attackChecklist = generate_attack_checklist(
        attack_surface=attack_surface,
        threat_model=threat_model,
        target_profile=target_profile,
        triage=triage,
        phase3_synthesis=phase3_synthesis,
        objective_answers=(
            _jev_objective_answers(repo, attack_surface, scope, js) if js is not None else None
        ),
    )

    # 4B.7
    ws.offChainActors = map_offchain_actors(
        repo, actors=actors, fingerprint=fingerprint,
        environment=environment, scope=scope,
    )

    # 4B.8
    ws.crossContractAccounting = analyze_cross_contract_accounting(
        repo,
        graph_analysis=graph_analysis,
        accounting_equations=ws.accountingEquations,
        value_flow=value_flow,
        invariants=invariants,
        fingerprint=fingerprint,
        code_scan=code_scan,
        environment=environment,
        scope=scope,
        flow_answers=(
            _jev_flow_answers(repo, _chains_of(graph_analysis), ws.accountingEquations, scope, js)
            if js is not None else None
        ),
        callback_answers=(
            _jev_callback_answers(repo, _chains_of(graph_analysis), ws.accountingEquations,
                                  scope, js)
            if js is not None else None
        ),
    )
    if js is not None:
        js.flush()

    if output_dir:
        save_raw(output_dir, "review-workspace", json.dumps(
            ws.to_dict(), indent=2,
        ))

    _log("done")
    return ws
