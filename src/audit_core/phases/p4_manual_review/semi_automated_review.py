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
from audit_core.phases.p4_manual_review.automated_review_prep import (
    _resolve_is_soroban,
)
from audit_core.runner import log, save_raw, which

PHASE = "4B"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────


def _sol_dirs(repo: Path) -> list[Path]:
    """Return existing Solidity source directories."""
    candidates = ["src", "contracts", "solidity", "protocol"]
    return [repo / d for d in candidates if (repo / d).is_dir()]


# Directory segments and filename markers that denote test / mock / build
# artifacts. Excluded from the .sol source gather (mirrors the .rs test filter)
# so a mock's transfer/require/rounding does not pollute the accounting / auth /
# MEV scans, and a ``MockVault.sol`` is not picked up as an implementation of
# ``Vault`` by the substring match in ``_contract_files``.
_SOL_EXCLUDE_DIRS: frozenset[str] = frozenset({
    "test", "tests", "mock", "mocks", "mockups", "script", "scripts",
    "node_modules", "out", "cache", "artifacts", "coverage", "target",
    "forge-std", "ds-test",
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


def _sol_files(dirs: list[Path], repo: Path) -> list[Path]:
    """Return all non-test/mock ``.sol`` files under the given directories.

    Test/mock/build files are excluded (relative to *repo*) so they don't
    pollute the accounting/auth/MEV scans — the ``.sol`` counterpart of the
    ``.rs`` test filter in :func:`_rs_source_files`."""
    files: list[Path] = []
    for d in dirs:
        files.extend(
            f for f in sorted(d.rglob("*.sol")) if not _is_excluded_sol(f, repo)
        )
    return files


def _rs_source_files(repo: Path) -> list[Path]:
    """Return non-test .rs files under the repo."""
    return sorted(
        p for p in repo.rglob("*.rs")
        if "target" not in p.parts
        and not any(seg in p.parts for seg in ("tests", "test"))
    )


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

_FEE_RE = re.compile(
    r"\b(fee|reward|accrued|pending|debt|liability|index)\b",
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


def _is_fee_state_var(line: str, name: str) -> bool:
    """Gate fee-reward tagging to genuine contract state variables.

    ``_FEE_RE`` matches generic ledger words (``fee``/``reward``/``accrued``/
    ``pending``/``debt``/``liability``/``index``); without a context gate a local
    loop counter such as ``uint index = 0;`` was mis-tagged as an
    ``AccountingVar(role="fee-reward")`` and fed the fee-stacking / fee-truncation
    correlation. Only a state-variable declaration — typed, named after the
    keyword, and carrying a visibility/mutability modifier — qualifies."""
    m = _STATE_VAR_TYPE_RE.match(line)
    if not m or m.group(2) != name:
        return False
    return bool(_STATE_VAR_MODIFIER_RE.search(line))


def extract_accounting_equations(
    repo: Path,
    value_flow: dict | None = None,
    invariants: dict | None = None,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[AccountingEquation]:
    """4B.1 — Find accounting-related variables and flag rounding.

    For Soroban repos scans ``.rs`` files for ``i128``/``u128`` amount
    variables, ``token::Client`` interactions, and arithmetic operations.
    For EVM repos scans ``.sol`` files.
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    if is_soroban:
        equations = _extract_rs_accounting(repo, value_flow, invariants)
        _log(f"extracted accounting equations from {len(equations)} Soroban crates")
        return equations

    dirs = _sol_dirs(repo)
    per_contract: dict[str, AccountingEquation] = {}

    for sol in _sol_files(dirs, repo):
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
        # Tracks whether the current line sits inside a `/* … */` block, so a
        # `/` in NatSpec prose ("proposals and/or vetoes") is not a rounding
        # site. Cheap single-pass state, not a full lexer. (#2353)
        in_block_comment = False

        for i, line in enumerate(text.splitlines(), 1):
            was_in_block = in_block_comment
            opens, closes = line.count("/*"), line.count("*/")
            if opens > closes:
                in_block_comment = True
            elif closes > 0 and closes >= opens:
                in_block_comment = False
            # A line that *starts* inside a block comment is comment text, even
            # if it also closes the block.
            in_block_comment_line = was_in_block or (opens > 0 and closes == 0)
            if _ACCOUNTING_RE.search(line):
                m = _ACCOUNTING_RE.search(line)
                name = m.group(1) if m else ""
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=name,
                    varType=_extract_sol_type(line, name),
                    role=_classify_accounting_role(name),
                ))
            fee_m = _FEE_RE.search(line)
            if fee_m and "=" in line and _is_fee_state_var(line, fee_m.group(1)):
                name = fee_m.group(1)
                acct_hits.append(AccountingVar(
                    contract=contract_name,
                    name=name,
                    varType=_extract_sol_type(line, name),
                    role="fee-reward",
                ))
            # Rounding: scan only the code slice before any ``//`` comment so a
            # trailing comment word can't false-positive, and match a division
            # whose denominator is a word or ``(`` (parenthesised denominator).
            code = line.split("//", 1)[0]
            # `_ROUNDING_RE` records any `/` followed by a word char or `(` as a
            # suspicious-rounding site. The `//`-slice above and the `(?<![/*])`
            # lookbehind cover line and block *delimiters*, but not the `/` in a
            # relative import path (`"./interfaces/IVault.sol"`) nor a `/` inside
            # a block-comment *body* ("proposals and/or vetoes") — so contracts
            # with zero arithmetic got an AccountingEquation, and
            # `_pass3_rounding_propagation` escalated the flow's risk from low
            # to medium on it. Imports/pragmas carry no arithmetic, and
            # comment bodies are not code. (#2353)
            if (not _NON_ARITHMETIC_LINE_RE.match(code)
                    and not in_block_comment_line
                    and _ROUNDING_RE.search(code)):
                rounding_hits.append(f"{rel}:{i}: {line.strip()}")
            # Detect share-price equations (e.g. amount * totalSupply / totalAssets)
            seq = _SHARE_EQUATION_RE.search(line)
            if seq:
                share_equations.append(seq.group(1).strip())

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
    _log(f"extracted accounting equations from {len(equations)} contracts")
    return equations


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

        # Use crate name from directory structure
        parts = rs.parts
        crate_name = parts[-2] if len(parts) >= 2 else rs.stem

        acct_hits: list[AccountingVar] = []
        rounding_hits: list[str] = []
        share_equations: list[str] = []
        # Tracks whether the current line sits inside a `/* … */` block, so a
        # `/` in NatSpec prose ("proposals and/or vetoes") is not a rounding
        # site. Cheap single-pass state, not a full lexer. (#2353)
        in_block_comment = False

        for i, line in enumerate(text.splitlines(), 1):
            was_in_block = in_block_comment
            opens, closes = line.count("/*"), line.count("*/")
            if opens > closes:
                in_block_comment = True
            elif closes > 0 and closes >= opens:
                in_block_comment = False
            # A line that *starts* inside a block comment is comment text, even
            # if it also closes the block.
            in_block_comment_line = was_in_block or (opens > 0 and closes == 0)
            if _RS_ACCOUNTING_RE.search(line):
                m = _RS_ACCOUNTING_RE.search(line)
                name = m.group(1) if m else ""
                # Determine type from i128/u128 annotations
                var_type = "i128" if "i128" in line else ("u128" if "u128" in line else "")
                acct_hits.append(AccountingVar(
                    contract=crate_name,
                    name=name,
                    varType=var_type,
                    role=_classify_rs_accounting_role(name),
                ))
            # Same guard as the Solidity path: a `/` inside a `/* … */` body is
            # prose, not a rounding site. (#2353)
            if (_RS_ROUNDING_RE.search(line) and "/=" not in line
                    and not line.strip().startswith("//")
                    and not in_block_comment_line):
                rounding_hits.append(f"{rel}:{i}: {line.strip()}")
            seq = _RS_SHARE_EQ_RE.search(line)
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

    return list(per_crate.values())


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


def prepare_diff_targets(
    repo: Path,
    provenance: dict | None = None,
    target_profile: dict | None = None,
) -> list[DiffTarget]:
    """4B.2 — Identify vendored deps that were modified from reference."""
    targets: list[DiffTarget] = []
    vendored = (provenance or {}).get("vendoredDeps", [])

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
        targets.append(DiffTarget(
            reference=path,
            modifiedFiles=mod_files,
            addedLines=added,
            removedLines=removed,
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


def _strip_comments(text: str) -> str:
    """Remove ``/* … */`` block comments (incl. NatSpec ``/** … */``) and ``//``
    line comments so a commented-out or documentation mention of slippage /
    deadline (e.g. ``// add slippage later`` or ``@param deadline``) is not
    mistaken for real protection (#1094)."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _function_extent(lines: list[str], idx0: int) -> str:
    """Joined source of the function whose signature starts at 0-based line
    *idx0*, from that signature through its matching closing brace (or the
    ``;`` of a bodyless interface/abstract declaration).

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
    every interface / abstract method)."""
    for j in range(idx0, len(lines)):
        seg = re.sub(r"//[^\n]*", "", lines[j])
        seg = re.sub(r"/\*.*?\*/", "", seg)
        if "{" in seg:
            return False
        if ";" in seg:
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
) -> list[MevSurface]:
    """4B.3 — Find value-changing functions missing slippage/deadline.

    MEV (miner/validator-extracted value) is an EVM-specific concern.
    For Soroban repos this function always returns an empty list — there
    is no mempool or front-running surface on Stellar.
    """
    if _resolve_is_soroban(fingerprint, environment, scope):
        _log("MEV surface detection skipped (Soroban — no mempool)")
        return []

    # Cross-reference detected functions against value-flow transfer sites so
    # ``isValueChanging`` reflects real value movement. When no value_flow is
    # threaded through (or it carries no transfer sites) we cannot cross-
    # reference, so fall back to the detector's intent — ``_MEV_FUNC_RE`` only
    # matches inherently value-moving verbs — preserving the previous behaviour.
    vf_funcs = _value_flow_functions(value_flow)

    dirs = _sol_dirs(repo)
    surfaces: list[MevSurface] = []

    for sol in _sol_files(dirs, repo):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name

        lines = text.splitlines()
        for i, line in enumerate(lines, 1):
            sig = _FUNC_SIG_RE.search(line)
            if not sig:
                continue

            func_name = sig.group(1)
            # Scope slippage/deadline detection to THIS function's own extent and
            # drop comments first. A fixed 30-line look-ahead spilled into a
            # neighbouring function whose minOut/deadline param — or an in-body
            # comment like "// add slippage later" / a NatSpec "@param deadline"
            # — masked the missing-protection finding (false negative). (#1094)
            window = _strip_comments(_function_extent(lines, i - 1))

            # A MEV surface is either a value-moving function BY NAME, or any
            # function whose body performs a swap via an interface cast
            # (harvest/rebalance/zap calling IRouter(r).swapXxx(...)) — the
            # latter previously slipped through name-only keying (#1093).
            name_is_swap = bool(_MEV_FUNC_RE.search(line))
            cast_swap = bool(_INTERFACE_SWAP_RE.search(window))
            if not (name_is_swap or cast_swap):
                continue

            # A bodyless interface/abstract declaration has no body to protect —
            # skip it so a signature-only ``function swap(...) external;`` isn't
            # false-flagged as missing slippage/deadline.
            if _function_is_bodyless(lines, i - 1):
                continue

            has_slippage = bool(_SLIPPAGE_RE.search(window))
            has_deadline = "deadline" in window.lower()

            if has_slippage and has_deadline:
                continue

            missing = "both"
            if has_slippage:
                missing = "deadline"
            elif has_deadline:
                missing = "slippage"

            is_value_changing = (
                func_name.lower() in vf_funcs if vf_funcs else True
            )

            surfaces.append(MevSurface(
                function=func_name,
                file=rel,
                line=i,
                missingProtection=missing,
                isValueChanging=is_value_changing,
            ))

    _log(f"found {len(surfaces)} MEV surfaces")
    return surfaces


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
            raw_label = item.get("title", item.get("detector", str(item)))
            if isinstance(raw_label, str):
                label = raw_label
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
            if not _findings_cover_cluster(name, findings):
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

    _log(
        f"aggregated coverage gaps: {len(gaps.unresolvedSuspicious)} suspicious, "
        f"{len(gaps.untestedRiskClusters)} untested clusters, "
        f"{len(gaps.zeroCoverageFunctions)} zero-coverage"
    )
    return gaps


# ── 4B.5  Fuzz Scaffold Generation ─────────────────────────────────────


def generate_fuzz_scaffolds(
    repo: Path,
    invariants: dict | None = None,
    *,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[FuzzScaffold]:
    """4B.5 — Generate fuzz harness scaffolds from invariants.

    For Soroban repos emits ``proptest`` and ``cargo-fuzz`` scaffolds
    targeting public ``pub fn`` entry points.  For EVM repos uses
    ``slither-prop`` if available.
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
            parts = rs.parts
            crate_name = parts[-2] if len(parts) >= 2 else rs.stem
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
            for sol in _sol_files(_sol_dirs(repo), repo):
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
) -> list[AttackChecklistItem]:
    """4B.6 — Generate 12-objective × topRiskContracts checklist.

    When *phase3_synthesis* is provided ``_infer_relevant_objectives`` reads
    synthesis signals (custodyLeadCrossRef, reviewPriorityQueue,
    unvalidatedHypotheses) instead of raw triage leads.

    The *target_profile*'s ``priorityObjectives`` shape the checklist (#1274):
    an objective the profile prioritises is always marked relevant and annotated,
    even when threat-model/triage signals would leave it out — this is the
    protocol-type focus the target-profile exists to provide.
    """
    _atk = attack_surface or {}
    top_contracts = _atk.get("topRiskContracts") or _atk.get("attackSurface") or []
    priority_objs = _priority_objective_nums(target_profile)
    checklist: list[AttackChecklistItem] = []

    for contract in top_contracts:
        # Support both {name:...} and {target:...} shapes
        if isinstance(contract, dict):
            name = contract.get("name") or contract.get("target") or str(contract)
        else:
            name = str(contract)
        relevant_objs = _infer_relevant_objectives(
            name, threat_model, triage, phase3_synthesis=phase3_synthesis,
        )
        for obj_num, obj_label in _OBJECTIVES:
            is_priority = obj_num in priority_objs
            base_relevant = obj_num in relevant_objs if relevant_objs else True
            checklist.append(AttackChecklistItem(
                contract=name,
                objective=obj_num,
                objectiveLabel=obj_label,
                relevant=base_relevant or is_priority,
                notes="target-profile priority objective" if is_priority else "",
            ))

    _log(f"generated attack checklist: {len(checklist)} items")
    return checklist


# ── 4B.7  Off-Chain Actor Mapping ───────────────────────────────────────

_OFFCHAIN_PATTERNS: list[tuple[str, str]] = [
    (r"\bkeeper\b", "keeper"),
    (r"\brelayer\b", "relayer"),
    (r"\bsigner\b", "signer"),
    # 4B.7 signature-verification verbs imply an off-chain signer whose key
    # material must be assumed compromisable (ecrecover / ERC-1271 / EIP-712).
    (r"\becrecover\b|ECDSA\.recover|isValidSignature|EIP-?712", "signer"),
    # operator / executor / resolver: privileged control-plane actors
    # (doc 4B.7, 11.2).  Substring match catches modifiers like `onlyOperator`;
    # the negative lookbehind drops only the ERC-721/1155 `address operator`
    # param shape — so a genuine control site like `require(msg.sender ==
    # operator);` (which ends in `)`) is no longer suppressed.
    (r"(?<!address )(?:operator|executor|resolver)", "operator"),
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

    dirs = _sol_dirs(repo)
    compiled_sol = [(re.compile(p, re.IGNORECASE), role) for p, role in _OFFCHAIN_PATTERNS]

    for sol in _sol_files(dirs, repo):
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
                    function="",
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
                function="",
                transferType=mt.group(1),
                amountTracked="amount" in line.lower() or "value" in line.lower(),
                file=rel,
                line=i,
            ))
        mm = _MINT_BURN_RE.search(line)
        if mm:
            edges.append(TokenFlowEdge(
                contract=contract,
                function="",
                transferType=mm.group(1).lstrip("_"),
                amountTracked="amount" in line.lower(),
                file=rel,
                line=i,
            ))

    return edges


def _contract_files(repo: Path, contract_name: str, is_soroban: bool) -> list[Path]:
    """Find source files matching a contract name, excluding test/mock/build
    files so a ``MockVault.sol`` isn't picked up as an implementation of
    ``Vault`` by the substring match."""
    ext = "*.rs" if is_soroban else "*.sol"
    lc = contract_name.lower()
    exact: list[Path] = []
    fuzzy: list[Path] = []
    for p in repo.rglob(ext):
        if is_soroban:
            if "target" in p.parts or any(
                seg in p.parts for seg in ("tests", "test")
            ):
                continue
        elif _is_excluded_sol(p, repo):
            continue
        stem = p.stem.lower()
        if stem == lc:
            exact.append(p)
        elif lc in stem and stem != f"i{lc}":
            # Skip the `I<Name>` interface companion: an interface's bodyless
            # `function transfer(...) external;` was accepted as a real transfer
            # edge, flipping a conservation violation to "verified". (#2355)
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
) -> list[CrossContractAccountingFlow]:
    """Pass 1: Check token flow conservation across cross-contract chains."""
    flows: list[CrossContractAccountingFlow] = []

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
            for fpath in _contract_files(repo, cname, is_soroban):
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
            note = (
                f"Transfer at {contracts_with_transfers} but not all "
                f"contracts ({set(contracts) - contracts_with_transfers})"
            )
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


def _pass2_fee_propagation(
    flows: list[CrossContractAccountingFlow],
    equations: list[AccountingEquation],
) -> list[str]:
    """Pass 2: Detect fee stacking and fee-truncation across chains."""
    risks: list[str] = []

    # Build per-contract fee-variable index
    contract_fees: dict[str, list[str]] = {}
    for eq in equations:
        for v in eq.variables:
            if v.role == "fee-reward":
                contract_fees.setdefault(eq.contract, []).append(v.name)

    for flow in flows:
        fee_contracts = [c for c in flow.contracts if c in contract_fees]
        if len(fee_contracts) >= 2:
            risks.append(
                f"fee-stacking: {fee_contracts} independently take fees on chain "
                f"{' → '.join(flow.contracts)}"
            )
            flow.feePoints = [
                f"{c}: {', '.join(contract_fees[c])}" for c in fee_contracts
            ]
            if flow.risk == "low":
                flow.risk = "medium"

        # Fee + rounding at same contract
        contract_rounding: dict[str, list[str]] = {}
        for eq in equations:
            if eq.suspiciousRounding:
                contract_rounding[eq.contract] = eq.suspiciousRounding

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

    contract_rounding: dict[str, list[str]] = {}
    for eq in equations:
        if eq.suspiciousRounding:
            contract_rounding[eq.contract] = eq.suspiciousRounding

    for flow in flows:
        rounding_contracts = [c for c in flow.contracts if c in contract_rounding]
        if len(rounding_contracts) >= 2:
            risks.append(
                f"compounding-rounding: {rounding_contracts} both have rounding "
                f"on chain {' → '.join(flow.contracts)}"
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
                chain_pairs.add((contracts[i], contracts[j]))

    for ca, cb in chain_pairs:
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
                            note=f"auto-detected from {role_a} ↔ {role_b}",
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
) -> list[CallbackAccountingHazard]:
    """Pass 5: Detect callback accounting hazards in cross-contract chains."""
    hazards: list[CallbackAccountingHazard] = []

    # Collect accounting variable names per contract
    contract_acct_vars: dict[str, list[str]] = {}
    for eq in equations:
        for v in eq.variables:
            contract_acct_vars.setdefault(eq.contract, []).append(v.name)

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
            acct_vars = contract_acct_vars.get(cname, [])
            if not acct_vars:
                continue

            for fpath in _contract_files(repo, cname, is_soroban):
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
                            ))

    return hazards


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
                    f"{' → '.join(flow.contracts)} has scanner findings: "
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
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    ga = graph_analysis if isinstance(graph_analysis, dict) else {}
    # graph-analysis.json nests chains under callGraph; accept flat dict too.
    # Coerce null/non-dict shapes so a malformed artifact can't abort the run.
    cg = ga.get("callGraph")
    cg = cg if isinstance(cg, dict) else {}
    chains: list = _as_list(cg.get("crossContractChains"))
    if not chains:
        chains = _as_list(ga.get("crossContractChains"))
    equations = accounting_equations or []

    if not chains and not equations:
        _log("no cross-contract chains or accounting equations — skipping 4B.8")
        return CrossContractAccountingReport()

    # Pass 1: Token flow conservation
    flows = _pass1_token_flow_conservation(repo, chains, is_soroban)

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
                    f"{' → '.join(flow.contracts)}: {overlap} "
                    "(flagged by p1 value-flow)"
                )
                if flow.risk in ("", "low"):
                    flow.risk = "medium"

    # Pass 3: Rounding propagation
    rounding_risks = _pass3_rounding_propagation(flows, equations)

    # Pass 4: Cross-contract invariant linking
    inv_links = _pass4_invariant_linking(equations, chains)

    # Pass 5: Callback accounting hazards
    cb_hazards = _pass5_callback_hazards(repo, chains, equations, is_soroban)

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

    # 4B.1
    ws.accountingEquations = extract_accounting_equations(
        repo, value_flow=value_flow, invariants=invariants, fingerprint=fingerprint,
        environment=environment, scope=scope,
    )

    # 4B.2
    ws.diffTargets = prepare_diff_targets(
        repo, provenance=provenance, target_profile=target_profile,
    )

    # 4B.3
    ws.mevSurfaces = detect_mev_surfaces(
        repo, review_prep=review_prep, fingerprint=fingerprint,
        environment=environment, scope=scope, value_flow=value_flow,
    )

    # 4B.4
    ws.coverageGaps = aggregate_coverage_gaps(
        triage=triage,
        threat_model=threat_model,
        attack_surface=attack_surface,
        review_prep=review_prep,
        coverage_analysis=coverage_analysis,
        phase3_synthesis=phase3_synthesis,
    )

    # 4B.5
    ws.fuzzScaffolds = generate_fuzz_scaffolds(
        repo, invariants=invariants, skip_tools=skip_tools, fingerprint=fingerprint,
        environment=environment, scope=scope,
    )

    # 4B.6
    ws.attackChecklist = generate_attack_checklist(
        attack_surface=attack_surface,
        threat_model=threat_model,
        target_profile=target_profile,
        triage=triage,
        phase3_synthesis=phase3_synthesis,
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
    )

    if output_dir:
        save_raw(output_dir, "review-workspace", json.dumps(
            ws.to_dict(), indent=2,
        ))

    _log("done")
    return ws
