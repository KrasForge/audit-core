"""
Phase 1.2.5 — Pass 5: Test Scan

Scans test files to understand what invariants are tested,
what edge cases are missing, and whether adversarial scenarios exist.
→ populates fingerprint.testScan
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.models import SuiteCoverage, SuiteScan
from audit_core.phases.p1_fingerprinting.forge_coverage import (
    parse_lcov_to_records,
    records_to_test_coverage,
)
from audit_core.runner import log, run, save_raw, which
from audit_core.sol_scope import in_scope_sol_files

PHASE = "1.2.5"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── regex patterns ──────────────────────────────────────────────────────────

_TEST_FUNC = re.compile(r"\bfunction\s+(test\w+)")
_REVERT_TEST = re.compile(
    r"\b(test\w*Revert\w*|test\w*Fail\w*|expectRevert|vm\.expectRevert)\b"
)
_INVARIANT_TEST = re.compile(r"\b(invariant_\w+|function\s+invariant\w+)\b")
_FORK_USAGE = re.compile(
    r"\b(createFork|selectFork|vm\.createFork|vm\.selectFork|createSelectFork)\b"
)
_MAKE_ADDR = re.compile(r'makeAddr\(\s*"([^"]+)"\s*\)')

# Matched against a test's *name* reduced to whitespace-joined word tokens
# (see `_match_categories`), never against whole-file text, and every token is
# `\b`-anchored. The old boundary-free alternations searched the whole file, so
# ordinary identifiers and imports claimed a category as tested: `mev` matched
# the substring "meV" in `someVault`, and `reentr` matched the `ReentrancyGuard`
# import in any file that merely uses OZ's guard — telling the auditor that
# MEV/front-running and reentrancy are already covered by the suite when no such
# test exists, which suppresses a whole review lane. Claiming a category is
# tested is the expensive direction to get wrong, so the evidence is now the
# test name alone; a category named only in a body idiom is withheld. (#3169)
_CATEGORY_PATTERNS: dict[str, re.Pattern] = {
    "reentrancy": re.compile(r"\breentran(?:cy|t)\b", re.IGNORECASE),
    "replay": re.compile(r"\breplay\b", re.IGNORECASE),
    "rounding": re.compile(r"\b(?:rounding|precision|dust)\b", re.IGNORECASE),
    "upgrade": re.compile(r"\bupgrade(?:s|d|able|ability)?\b", re.IGNORECASE),
    "access-control": re.compile(
        r"\b(?:only ?owner|only ?role|unauthori[sz]ed|access ?control)\b",
        re.IGNORECASE,
    ),
    "overflow": re.compile(r"\b(?:overflow|underflow)\b", re.IGNORECASE),
    "flash-loan": re.compile(r"\bflash ?loans?\b", re.IGNORECASE),
    "frontrun": re.compile(
        r"\b(?:mev|frontrun(?:ning)?|sandwich)\b", re.IGNORECASE
    ),
}


def _match_categories(test_names: list[str]) -> list[str]:
    """Security categories the suite actually *tests*, from its test names.

    Each name is reduced to its ordered word tokens and joined with spaces, so a
    camelCase Foundry name (``testFlashLoanAttack`` → ``test flash loan
    attack``) and an English mocha title (``"reverts on reentrancy"``) are both
    matched by the same `\\b`-anchored patterns. (#3169)
    """
    if not test_names:
        return []
    haystack = "\n".join(" ".join(_camel_tokens(n)) for n in test_names)
    return [cat for cat, pat in _CATEGORY_PATTERNS.items() if pat.search(haystack)]


# ── formal spec / invariant artifact patterns ──────────────────────────────

# Narrowed to the one unambiguous in-source marker. The pattern also carried
# `rule\s+\w+` / `invariant\s+\w+`, which fire on ordinary Solidity prose (a
# `// invariant: totalSupply == sum(balances)` comment is not a Certora
# artifact); CVL's own `rule`/`invariant` declarations live in the `.spec`/
# `.cvl` files that `_detect_formal_specs` discovers by extension. (#3171)
_CERTORA_PATTERN = re.compile(r"@custom:certora")
_SCRIBBLE_PATTERN = re.compile(r"///\s*#if_succeeds|///\s*#invariant")
_SMT_PATTERN = re.compile(r"pragma\s+experimental\s+SMTChecker")
_HALMOS_PATTERN = re.compile(r"\bcheck_\w+|\bhalmos\b")
_ECHIDNA_PATTERN = re.compile(r"\bechidna_\w+|\bproperty_\w+")


# ── per-file scan ──────────────────────────────────────────────────────────


@dataclass
class _TestFileScan:
    path: str
    test_names: list[str] = field(default_factory=list)
    revert_count: int = 0
    invariant_count: int = 0
    fork_refs: int = 0
    actor_labels: list[str] = field(default_factory=list)
    categories: list[str] = field(default_factory=list)


def _scan_test_file(fpath: Path, rel: str) -> _TestFileScan:
    """Extract test metadata from a single Solidity test file."""
    try:
        content = fpath.read_text(errors="replace")
    except OSError:
        return _TestFileScan(path=rel)

    test_names = _TEST_FUNC.findall(content)
    revert_count = len(_REVERT_TEST.findall(content))
    invariant_count = len(_INVARIANT_TEST.findall(content))
    fork_refs = len(_FORK_USAGE.findall(content))
    actor_labels = list(dict.fromkeys(_MAKE_ADDR.findall(content)))

    categories = _match_categories(test_names)

    return _TestFileScan(
        path=rel,
        test_names=test_names,
        revert_count=revert_count,
        invariant_count=invariant_count,
        fork_refs=fork_refs,
        actor_labels=actor_labels,
        categories=categories,
    )


# ── test file discovery ────────────────────────────────────────────────────


#: Directory names that hold a suite, in any project of the tree.
_TEST_DIR_NAMES = ("test", "tests", "t", "spec")

#: Directory names that hold contracts a Foundry `*.t.sol` can sit beside.
_SRC_DIR_NAMES = ("src", "contracts")

#: How deep to look for a sub-project. `projects/mochi-core/test` is depth 2;
#: `packages/*/…` the same. Bounded so a huge tree is not walked exhaustively.
_PROJECT_SCAN_DEPTH = 3

#: Never descend into these looking for sub-projects — union of the two prune
#: sets already used elsewhere in this module, so the Solidity and JS paths
#: agree about what is vendored. (#3563)
_WALK_SKIP_DIRS = frozenset({
    "node_modules", "lib", "out", "cache", "artifacts", "coverage", "dist",
    "build", "typechain", "typechain-types", "target", ".git", "venv",
    "audit-core",
})


def _project_dirs(repo: Path) -> list[Path]:
    """Every directory that could host a test suite: *repo* and its sub-projects.

    Discovery was anchored at the repo root, so a 3-project Hardhat monorepo
    reported only whatever sat at the root — on the Mochi target that was the
    audit harness's own smoke test, and the protocol's 20 real `it()` cases in
    `projects/*/test/*.ts` counted as 0. "20 cases exist and none can execute"
    and "the protocol is untested" are different signals with different
    remediation. (#3563)
    """
    found = [repo]
    level = [repo]
    for _ in range(_PROJECT_SCAN_DEPTH):
        children: list[Path] = []
        for parent in level:
            try:
                entries = sorted(p for p in parent.iterdir() if p.is_dir())
            except OSError:
                continue
            children += [
                p for p in entries
                if p.name.lower() not in _WALK_SKIP_DIRS
                and not p.name.startswith(".")
                and p.name not in _TEST_DIR_NAMES
            ]
        found += [
            d for d in children
            if any((d / n).is_dir() for n in (*_TEST_DIR_NAMES, *_SRC_DIR_NAMES))
        ]
        level = children
    seen: set[Path] = set()
    unique: list[Path] = []
    for d in found:
        if d not in seen:
            seen.add(d)
            unique.append(d)
    return unique


def _find_test_files(repo: Path) -> list[Path]:
    """Collect Solidity test files from every project's test directories.

    Vendored trees are pruned here the way `_find_js_test_files` already prunes
    them: a submodule under `test/` used to inflate `testCount`,
    `adversarialTestsExist` and `categoriesTested`. (#3563)
    """
    files: list[Path] = []
    for root in _project_dirs(repo):
        for name in _TEST_DIR_NAMES:
            d = root / name
            if d.is_dir():
                files.extend(d.rglob("*.sol"))
        # Also pick up *.t.sol files in src/ and contracts/ (Foundry convention)
        for name in _SRC_DIR_NAMES:
            d = root / name
            if d.is_dir():
                files.extend(d.rglob("*.t.sol"))
    return sorted({f for f in files if not _is_vendored(f, repo)})


# ── JS/TS (Hardhat / Truffle) test discovery ───────────────────────────────

# A Hardhat/Truffle suite lives in `test/*.{js,ts}`, not in Solidity, so the
# *.sol-only discovery above reported a fully tested protocol as having zero
# tests, `adversarialTestsExist=False`, and *every* contract untested — which
# downstream turns into a bogus "zero test coverage" attack-surface entry. The
# mocha/chai suite now gets the same treatment as a Foundry suite. (#2948)

# `it(` / `test(` / `specify(` with a string-literal title. The lookbehind
# rejects a *method* call — `/re/.test(s)` and `obj.it(` are not test cases.
_JS_TEST_CASE = re.compile(
    r"(?<![\w.$])(?:it|test|specify)"
    r"\s*(?:\.\s*(?:only|skip|failing|concurrent)\s*)?"
    r"\(\s*[\"'`]([^\"'`]*)"
)
# chai/waffle/hardhat-chai-matchers + OpenZeppelin test-helpers revert idioms.
_JS_REVERT = re.compile(
    r"\b(?:be\.reverted\w*|revertedWith\w*|expectRevert\w*|rejectedWith"
    r"|assert\.throws)\b"
)
# Deliberately narrow: only the two idioms that unambiguously mean "this test
# runs against a fork". A loose match here would claim fork coverage the suite
# does not have, which costs an auditor as much as missing it. (#2948)
_JS_FORK = re.compile(r"\bhardhat_reset\b|\bforking\s*:")
# `const [owner, alice] = await ethers.getSigners()` — the JS analogue of
# Foundry's `makeAddr("alice")` actor labels.
_JS_SIGNERS = re.compile(
    r"\[([^\]]*)\]\s*=\s*await\s+[\w.]*ethers\.getSigners\s*\(\s*\)"
)

_JS_TEST_SUFFIXES = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")

# Vendored / generated trees that can sit under a test dir; their contents are
# not this repo's test suite. (#2948)
_JS_PRUNE_DIRS = frozenset({
    "node_modules", "dist", "build", "out", "artifacts", "cache", "coverage",
    "typechain", "typechain-types", ".git",
})


def _find_js_test_files(repo: Path) -> list[Path]:
    """Collect JavaScript/TypeScript test files (Hardhat/Truffle mocha suites)
    from the common test directories. (#2948)

    Every JS/TS file under a test dir is collected, not just ``*.test.*`` —
    `test/Vault.ts` is the plain Hardhat convention. Counting is content-based
    (`it(`/`test(`), so a helper file that holds no test case contributes zero.
    """
    files: list[Path] = []
    for root in _project_dirs(repo):
        for name in _TEST_DIR_NAMES:
            d = root / name
            if not d.is_dir():
                continue
            for ext in _JS_TEST_SUFFIXES:
                for f in d.rglob(f"*{ext}"):
                    if not f.is_file() or f.name.endswith(".d.ts"):
                        continue
                    if any(p in _JS_PRUNE_DIRS for p in f.relative_to(repo).parts):
                        continue
                    files.append(f)
    return sorted(set(files))


def _scan_js_test_file(fpath: Path, rel: str) -> _TestFileScan:
    """Extract test metadata from a single JS/TS (mocha/chai) test file.

    Returns the same ``_TestFileScan`` shape as the Solidity path so the
    aggregates and the untested-path heuristic treat both suites alike — a
    contract named by an `it("… Vault …")` title or by `test/Vault.test.ts`
    counts as referenced. (#2948)
    """
    try:
        content = fpath.read_text(errors="replace")
    except OSError:
        return _TestFileScan(path=rel)

    test_names = [t.strip() for t in _JS_TEST_CASE.findall(content)]
    revert_count = len(_JS_REVERT.findall(content))
    fork_refs = len(_JS_FORK.findall(content))

    actor_labels: list[str] = []
    for group in _JS_SIGNERS.findall(content):
        for raw in group.split(","):
            label = raw.strip()
            # Skips `[, alice]` holes and `...rest` — neither is an actor name.
            if label.isidentifier():
                actor_labels.append(label)
    actor_labels = list(dict.fromkeys(actor_labels))

    categories = _match_categories(test_names)

    return _TestFileScan(
        path=rel,
        test_names=test_names,
        revert_count=revert_count,
        # A mocha suite carries no invariant-test idiom — withhold rather than
        # guess one from an English test title.
        invariant_count=0,
        fork_refs=fork_refs,
        actor_labels=actor_labels,
        categories=categories,
    )


# ── coverage parsing ───────────────────────────────────────────────────────

# The parenthetical `(hit/total)` counts are captured so the aggregate can be
# weighted by them (matching forge's own Total row) rather than an unweighted
# per-file mean. (#1808)
_COV_LINE = re.compile(
    r"\|\s*(\S+\.sol)\s*\|"
    r"\s*([\d.]+)%\s*\(([^)]*)\)\s*\|"
    r"\s*([\d.]+)%\s*\(([^)]*)\)\s*\|"
    r"\s*([\d.]+)%\s*\(([^)]*)\)\s*\|"
    r"\s*([\d.]+)%\s*\(([^)]*)\)\s*\|"
)

_COV_COUNT = re.compile(r"^\s*(\d+)\s*/\s*(\d+)\s*$")


def _parse_count_cell(cell: str) -> tuple[int, int] | None:
    """Parse a ``hit/total`` coverage cell into ``(hit, total)`` counts.

    Returns ``None`` when the cell isn't a plain ``hit/total`` pair, so the
    caller can fall back to the displayed percentage.
    """
    m = _COV_COUNT.match(cell)
    if not m:
        return None
    return int(m.group(1)), int(m.group(2))


def _parse_forge_coverage(
    output: str,
) -> tuple[SuiteCoverage, list[str], list[str]]:
    """Parse ``forge coverage`` table → (SuiteCoverage, zeroCov, lowBranch)."""
    cov = SuiteCoverage()
    zero_cov: list[str] = []
    low_branch: list[str] = []

    lines_pcts: list[float] = []
    stmts_pcts: list[float] = []
    branch_pcts: list[float] = []
    func_pcts: list[float] = []

    # Raw (hit, total) accumulators for count-weighted aggregation; only used
    # when every cell of every row exposes parseable counts. (#1808)
    tot = {"lh": 0, "lf": 0, "sh": 0, "sf": 0, "bh": 0, "bf": 0, "fh": 0, "ff": 0}
    have_counts = True

    for m in _COV_LINE.finditer(output):
        fname = m.group(1)
        l_pct = float(m.group(2))
        s_pct = float(m.group(4))
        b_pct = float(m.group(6))
        f_pct = float(m.group(8))

        lines_pcts.append(l_pct)
        stmts_pcts.append(s_pct)
        branch_pcts.append(b_pct)
        func_pcts.append(f_pct)

        l_cnt = _parse_count_cell(m.group(3))
        s_cnt = _parse_count_cell(m.group(5))
        b_cnt = _parse_count_cell(m.group(7))
        f_cnt = _parse_count_cell(m.group(9))
        if l_cnt and s_cnt and b_cnt and f_cnt:
            tot["lh"] += l_cnt[0]
            tot["lf"] += l_cnt[1]
            tot["sh"] += s_cnt[0]
            tot["sf"] += s_cnt[1]
            tot["bh"] += b_cnt[0]
            tot["bf"] += b_cnt[1]
            tot["fh"] += f_cnt[0]
            tot["ff"] += f_cnt[1]
        else:
            have_counts = False

        if l_pct == 0.0 and f_pct == 0.0:
            zero_cov.append(fname)
        if b_pct < 50.0:
            low_branch.append(fname)

    if lines_pcts:
        if have_counts:
            # Count-weighted aggregation — a small file no longer weighs the
            # same as a large one, matching forge's Total and the LCOV path
            # (`records_to_test_coverage`). (#1808)
            cov.linePercent = round(tot["lh"] / tot["lf"] * 100, 2) if tot["lf"] else 0.0
            cov.statementPercent = round(tot["sh"] / tot["sf"] * 100, 2) if tot["sf"] else 0.0
            cov.branchPercent = round(tot["bh"] / tot["bf"] * 100, 2) if tot["bf"] else 0.0
            cov.functionPercent = round(tot["fh"] / tot["ff"] * 100, 2) if tot["ff"] else 0.0
        else:
            # Fallback: no parseable counts — unweighted per-file mean.
            cov.linePercent = round(sum(lines_pcts) / len(lines_pcts), 2)
            cov.statementPercent = round(sum(stmts_pcts) / len(stmts_pcts), 2)
            cov.branchPercent = round(sum(branch_pcts) / len(branch_pcts), 2)
            cov.functionPercent = round(sum(func_pcts) / len(func_pcts), 2)

    cov.zeroCoverage = zero_cov
    cov.lowBranchCoverage = low_branch
    return cov, zero_cov, low_branch


# ── bulloak .tree analysis ─────────────────────────────────────────────────

def _find_tree_files(repo: Path) -> list[Path]:
    """Find .tree files used by bulloak BTT specs."""
    files: list[Path] = []
    for name in ("test", "tests", "t", "spec"):
        d = repo / name
        if d.is_dir():
            files.extend(d.rglob("*.tree"))
    return sorted(set(files))


def _run_bulloak_check(
    repo: Path, tree_files: list[Path], output_dir: Path | None,
) -> list[str]:
    """Run ``bulloak check`` and return list of missing branches."""
    if not which("bulloak"):
        _log("bulloak not found, skipping")
        return []

    missing: list[str] = []
    lines: list[str] = []
    unparsed: list[str] = []
    for tf in tree_files:
        result = run(["bulloak", "check", str(tf)], cwd=repo, timeout=60)
        raw = (result.stdout or "") + (result.stderr or "")
        rel = str(tf.relative_to(repo))
        lines.append(f"--- {rel} ---")
        lines.append(raw)
        if result.returncode == 0:
            continue
        # Keep only the lines that actually name a missing branch, mirroring the
        # p2 parser (`spec_reconstruction._run_bulloak`). Appending every
        # non-empty line inflated the count several-fold — one real gap emits a
        # `warn:` line, a `-->` location line and a `warn: 1 check failed …`
        # summary, i.e. 3 entries for 1 branch — and, when bulloak exited
        # non-zero for an unrelated reason (an unparseable .tree), fabricated
        # "missing branches" out of pure error text. The `startswith("---")`
        # guard could never fire: the separators go into `lines`, not `raw`.
        # Diagnostics stay in the raw dump. (#3173)
        matched = 0
        for line in raw.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith(("-->", "---")):
                continue
            low = stripped.lower()
            if "missing" in low or "not found" in low:
                missing.append(stripped)
                matched += 1
        if not matched:
            unparsed.append(rel)

    if unparsed:
        # empty ≠ clean: bulloak failed on these trees without naming a branch,
        # so their BTT coverage is unknown, not complete. (#3173)
        _log(
            f"bulloak: {len(unparsed)} tree file(s) failed without a "
            f"missing-branch report (see raw bulloak-check): "
            f"{', '.join(unparsed[:5])}"
        )

    save_raw(output_dir, "bulloak-check", "\n".join(lines))
    _log(f"bulloak: {len(tree_files)} tree files, {len(missing)} missing branches")
    return missing


# ── untested path detection ───────────────────────────────────────────────


# Common test-file affix tokens that don't identify the contract-under-test;
# tolerated at the leading/trailing edge when matching a test-file name to a
# scope contract (e.g. ``VaultInvariant`` → ``Vault``). (#1808)
_TEST_AFFIX_TOKENS = frozenset({
    "test", "tests", "spec", "specs", "t", "invariant", "invariants",
    "fuzz", "handler", "handlers", "harness", "mock", "mocks", "scenario",
})

_TOKEN_HUMP = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z0-9]+|[A-Z]+")


def _camel_tokens(identifier: str) -> list[str]:
    """Split a camelCase / snake_case / path-ish identifier into ordered,
    lowercase word tokens (e.g. ``testBridgeDeposit`` → ``[test, bridge,
    deposit]``)."""
    tokens: list[str] = []
    for part in re.split(r"[^0-9A-Za-z]+", identifier):
        if not part:
            continue
        tokens.extend(h.lower() for h in _TOKEN_HUMP.findall(part))
    return tokens


def _seq_contains(needle: list[str], hay: list[str]) -> bool:
    """True if ``needle`` occurs as a contiguous token subsequence of ``hay``."""
    n = len(needle)
    if not n or n > len(hay):
        return False
    return any(hay[i:i + n] == needle for i in range(len(hay) - n + 1))


def _seq_is_prefix_or_suffix(needle: list[str], hay: list[str]) -> bool:
    """True if ``needle`` is a token-prefix or token-suffix of ``hay``."""
    n = len(needle)
    if not n or n > len(hay):
        return False
    return hay[:n] == needle or hay[-n:] == needle


def _file_names_contract(contract_tokens: list[str], file_tokens: list[str]) -> bool:
    """True if a test file's tokens name the contract (prefix/suffix), tolerating
    a single leading or trailing test-affix token."""
    if _seq_is_prefix_or_suffix(contract_tokens, file_tokens):
        return True
    if file_tokens and file_tokens[0] in _TEST_AFFIX_TOKENS:
        if _seq_is_prefix_or_suffix(contract_tokens, file_tokens[1:]):
            return True
    if file_tokens and file_tokens[-1] in _TEST_AFFIX_TOKENS:
        if _seq_is_prefix_or_suffix(contract_tokens, file_tokens[:-1]):
            return True
    return False


def _normalize_zero_coverage(
    zero_coverage: list[str], scope_contracts: list[str],
) -> list[str]:
    """Map forge zero-coverage identifiers onto their scope-contract paths by
    basename so the returned paths line up with ``scope.contracts``. (#1808)"""
    if not scope_contracts:
        return sorted(set(zero_coverage))
    scope_set = set(scope_contracts)
    # basename → scope path, but only for basenames that are UNIQUE within scope;
    # an ambiguous basename (``src/v1/Vault.sol`` vs ``src/v2/Vault.sol``) must not
    # silently misattribute a zero-coverage report to the wrong directory. (#1808)
    base_counts: dict[str, int] = {}
    for c in scope_contracts:
        base_counts[Path(c).name] = base_counts.get(Path(c).name, 0) + 1
    by_base = {Path(c).name: c for c in scope_contracts if base_counts[Path(c).name] == 1}
    normalized: list[str] = []
    for z in zero_coverage:
        if z in scope_set:                       # exact path match wins
            normalized.append(z)
        else:                                    # else unique-basename map, or keep as-is
            normalized.append(by_base.get(Path(z).name, z))
    return sorted(set(normalized))


def _determine_untested(
    scope_contracts: list[str],
    zero_coverage: list[str],
    scans: list[_TestFileScan],
) -> list[str]:
    """Return scope contracts with zero coverage or no test file referencing them."""
    # If forge coverage data exists, use it as authoritative source (normalized
    # onto scope-contract paths so the result lines up with the scope).
    if zero_coverage:
        normalized = _normalize_zero_coverage(zero_coverage, scope_contracts)
        if not scope_contracts:
            return normalized
        # `untestedPaths` means *scope contracts* with no coverage, per this
        # function's contract. forge also reports 0% for deploy scripts and
        # test mocks, which are never exercised by design; letting those
        # through put `script/Deploy.s.sol` and `test/mocks/MockToken.sol` on
        # the attack surface with rationale "zero test coverage" and crowded
        # out real targets. They stay on `testCoverage.zeroCoverage`, which
        # already carries the unfiltered forge list. (#2950)
        scope_set = set(scope_contracts)
        return [p for p in normalized if p in scope_set]

    # Heuristic fallback: check whether any test file/name references each
    # contract. Match on whole word tokens rather than a raw substring so that
    # e.g. ``Vault.sol`` is not deemed tested by ``test/OtherVaultThing.t.sol``
    # (which merely *contains* "vault"). (#1808)
    if not scope_contracts:
        return []

    name_token_lists: list[list[str]] = []
    file_token_lists: list[list[str]] = []
    dir_token_lists: list[list[str]] = []
    for scan in scans:
        for tn in scan.test_names:
            name_token_lists.append(_camel_tokens(tn))
        path = Path(scan.path)
        file_token_lists.append(_camel_tokens(path.stem))
        # Only the file *stem* was considered, so the per-function layout
        # `test/unit/<contract>/<fn>/<fn>.t.sol` (Sablier/PRB style) — where the
        # contract is named by a directory and never by the filename — matched
        # nothing and p1 published a fully tested contract as an attack-surface
        # item with rationale "zero test coverage". Directory tokens are matched
        # as a contiguous subsequence (a directory genuinely scopes the tests
        # under it) while the stem keeps the stricter affix-tolerant prefix/
        # suffix rule, so `test/OtherVaultThing.t.sol` still does not claim
        # `Vault.sol`. Generic suite-dir tokens are dropped so a contract
        # literally named `Test.sol` cannot match every path. (#3176)
        dir_token_lists.append([
            t for t in _camel_tokens(str(path.parent))
            if t not in _TEST_AFFIX_TOKENS
        ])

    untested: list[str] = []
    for contract in scope_contracts:
        c_tokens = _camel_tokens(Path(contract).stem)
        referenced = (
            any(_seq_contains(c_tokens, nt) for nt in name_token_lists)
            or any(_file_names_contract(c_tokens, ft) for ft in file_token_lists)
            or any(_seq_contains(c_tokens, dt) for dt in dir_token_lists)
        )
        if not referenced:
            untested.append(contract)
    return sorted(set(untested))


# ── formal spec detection ───────────────────────────────────────────────────


# Vendored / build trees whose `.sol` files are not this repo's source. Checked
# against every directory segment of the relative path — the old code compared
# against exactly two *top-level* dirs (`repo/lib`, `repo/node_modules`), so a
# monorepo whose dependencies live under `packages/*/node_modules` (or any
# nested `lib/`) read and scanned every dependency contract and attributed its
# annotations to the audited code: a clean target reported "scribble
# annotations (3 files)" it does not ship. Same shape as `_RS_PRUNE_DIRS`.
# (#3178)
_SOL_PRUNE_DIRS = frozenset({
    "lib", "node_modules", "out", "cache", "artifacts", ".git",
})


def _is_vendored(path: Path, repo: Path) -> bool:
    """True if any *directory* segment of ``path`` under ``repo`` is a vendored
    or build tree. The filename is excluded from the check so a real source file
    named ``out.sol`` is not pruned. (#3178)"""
    try:
        parts = path.relative_to(repo).parts[:-1]
    except ValueError:
        return False
    return any(p in _SOL_PRUNE_DIRS for p in parts)


def _detect_formal_specs(repo: Path) -> list[str]:
    """Detect existing formal verification artifacts in the repo."""
    specs: list[str] = []

    # Certora CVL specs, anywhere in the repo rather than only under a
    # top-level `spec/`/`certora/`: a repo that keeps them in `certora-specs/`
    # or `formal/` reported no formal artifacts at all, so the audit concluded
    # no formal verification exists and skipped the p5 formal lane. (#3171)
    cvl_files = [
        f
        for f in list(repo.rglob("*.spec")) + list(repo.rglob("*.cvl"))
        if not _is_vendored(f, repo)
    ]
    if cvl_files:
        specs.append(f"certora ({len(cvl_files)} spec files)")

    # Echidna / Medusa config files
    if (repo / "echidna.yaml").exists():
        specs.append("echidna (echidna.yaml)")
    if (repo / "medusa.json").exists():
        specs.append("medusa (medusa.json)")

    # Scan source files for inline formal spec annotations
    all_sol = list(repo.rglob("*.sol"))

    certora_files: list[str] = []
    scribble_files: list[str] = []
    smt_files: list[str] = []
    halmos_files: list[str] = []
    echidna_files: list[str] = []

    for f in all_sol:
        if _is_vendored(f, repo):
            continue
        try:
            text = f.read_text(errors="replace")
        except OSError:
            continue
        rel = str(f.relative_to(repo))

        # `_CERTORA_PATTERN` was compiled and then never applied, so an
        # `@custom:certora` annotated source was invisible to this pass. (#3171)
        if _CERTORA_PATTERN.search(text):
            certora_files.append(rel)
        if _SCRIBBLE_PATTERN.search(text):
            scribble_files.append(rel)
        if _SMT_PATTERN.search(text):
            smt_files.append(rel)
        if _HALMOS_PATTERN.search(text):
            halmos_files.append(rel)
        if _ECHIDNA_PATTERN.search(text):
            echidna_files.append(rel)

    if certora_files:
        specs.append(f"certora annotations ({len(certora_files)} files)")
    if scribble_files:
        specs.append(f"scribble annotations ({len(scribble_files)} files)")
    if smt_files:
        specs.append(f"SMTChecker pragmas ({len(smt_files)} files)")
    if halmos_files:
        specs.append(f"halmos symbolic tests ({len(halmos_files)} files)")
    if echidna_files:
        specs.append(f"echidna/medusa properties ({len(echidna_files)} files)")

    return specs


def _scope_contracts(repo: Path, scope: dict, fingerprint: dict) -> list[str]:
    """The in-scope contract paths for the untested-path check. (#3180)

    ``run_test_scan`` is handed ``scope.json`` by the CLI but read only
    ``fingerprint.scope.contracts``, so running ``test-scan`` before
    ``surface-scan`` populated that block produced an empty ``untestedPaths``
    with no indication the check was a no-op — indistinguishable from "every
    contract is tested". The scope artifact is now the documented fallback.
    """
    # `or {}` guards an explicit ``"scope": null`` in fingerprint.json, and
    # `or []` an explicit ``"contracts": null`` — `.get(k, default)` covers only
    # an *absent* key.
    contracts = (fingerprint.get("scope") or {}).get("contracts") or []
    known = [c for c in contracts if isinstance(c, str) and c]
    if known:
        return known
    # Only when scope.json actually declares an in-scope list: an empty
    # `inScope` means "the whole repo", and resolving that here would put the
    # test contracts themselves on `untestedPaths`.
    if scope.get("inScope") or []:
        return in_scope_sol_files(repo, scope)
    return []


# ── orchestrator ────────────────────────────────────────────────────────────


def run_test_scan(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    environment: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> SuiteScan:
    """Phase 1.2.5 — scan test files and coverage → SuiteScan."""
    _log("starting test scan")

    # ── Soroban dispatch ────────────────────────────────────────────────
    framework = environment.get("framework", "")
    if framework == "soroban":
        return _run_soroban_test_scan(
            repo, scope, fingerprint,
            output_dir=output_dir, skip_tools=skip_tools,
        )

    # ── discover test files ─────────────────────────────────────────────
    test_files = _find_test_files(repo)
    # The JS/TS suite is scanned unconditionally rather than gated on
    # `environment.framework`: `environment` is often `{}` (environment.json
    # absent), and a Foundry target can still ship a mocha suite. (#2948)
    js_test_files = _find_js_test_files(repo)
    _log(
        f"found {len(test_files)} Solidity and {len(js_test_files)} "
        f"JS/TS test files"
    )

    # ── per-file scan ───────────────────────────────────────────────────
    def _rel(fpath: Path) -> str:
        try:
            return str(fpath.relative_to(repo))
        except ValueError:
            return fpath.name

    scans: list[_TestFileScan] = []
    sol_scans: list[_TestFileScan] = []
    js_scans: list[_TestFileScan] = []
    for fpath in test_files:
        sol_scans.append(_scan_test_file(fpath, _rel(fpath)))
    for fpath in js_test_files:
        js_scans.append(_scan_js_test_file(fpath, _rel(fpath)))
    scans = [*sol_scans, *js_scans]
    # Per-language counts, so "1 Foundry smoke test" and "20 Hardhat cases" are
    # not one scalar. Only a language that contributed a file is listed, so an
    # absent suite reads as absent rather than as a measured zero. (#3563)
    tests_by_framework = {
        k: v for k, v in (
            ("solidity", sum(len(s.test_names) for s in sol_scans)),
            ("js", sum(len(s.test_names) for s in js_scans)),
        ) if v or (k == "solidity" and test_files) or (k == "js" and js_test_files)
    }

    # ── aggregate ───────────────────────────────────────────────────────
    total_tests = sum(len(s.test_names) for s in scans)
    total_reverts = sum(s.revert_count for s in scans)
    total_invariants = sum(s.invariant_count for s in scans)
    total_forks = sum(s.fork_refs for s in scans)

    all_actors: list[str] = []
    for s in scans:
        all_actors.extend(s.actor_labels)
    unique_actors = sorted(set(all_actors))

    all_categories: list[str] = []
    for s in scans:
        all_categories.extend(s.categories)
    unique_categories = sorted(set(all_categories))

    adversarial = total_reverts > 0 or total_invariants > 0

    # ── raw output ──────────────────────────────────────────────────────
    test_func_lines = [
        f"{s.path}: {name}" for s in scans for name in s.test_names
    ]
    save_raw(output_dir, "test-functions", "\n".join(test_func_lines))

    revert_lines = [
        f"{s.path}: {s.revert_count} revert patterns"
        for s in scans
        if s.revert_count > 0
    ]
    save_raw(output_dir, "revert-tests", "\n".join(revert_lines))

    invariant_lines = [
        f"{s.path}: {s.invariant_count} invariant patterns"
        for s in scans
        if s.invariant_count > 0
    ]
    save_raw(output_dir, "invariant-tests", "\n".join(invariant_lines))

    actor_lines = [
        f"{s.path}: {', '.join(s.actor_labels)}"
        for s in scans
        if s.actor_labels
    ]
    save_raw(output_dir, "test-actors", "\n".join(actor_lines))

    # ── forge coverage ──────────────────────────────────────────────────
    cov = SuiteCoverage()
    zero_cov: list[str] = []
    cov_limitation = ""
    if skip_tools:
        cov_limitation = "coverage not measured: tool runs were skipped"
    elif not which("forge"):
        cov_limitation = (
            "coverage not measured: `forge` is not on PATH. A Hardhat-only "
            "project needs `hardhat_coverage`. Zero here is UNKNOWN, not zero "
            "coverage"
        )
    if not skip_tools and which("forge"):
        # Primary: LCOV structured output
        _log("running forge coverage --report lcov")
        result = run(
            ["forge", "coverage", "--report", "lcov"], cwd=repo, timeout=600,
        )
        lcov_path = repo / "lcov.info"
        if result.returncode == 0 and lcov_path.exists():
            lcov_raw = lcov_path.read_text(errors="replace")
            save_raw(output_dir, "forge-coverage-lcov", lcov_raw)
            records = parse_lcov_to_records(lcov_raw)
            if records:
                cov, zero_cov, _ = records_to_test_coverage(records)
                _log(
                    f"coverage (lcov): lines={cov.linePercent}% "
                    f"branches={cov.branchPercent}%"
                )

        # Fallback: summary table (regex-based)
        if not zero_cov and cov.linePercent == 0.0:
            _log("running forge coverage (summary fallback)")
            result = run(["forge", "coverage"], cwd=repo, timeout=600)
            raw = (result.stdout or "") + (result.stderr or "")
            save_raw(output_dir, "forge-coverage", raw)
            if result.returncode == 0 and result.stdout:
                cov, zero_cov, _ = _parse_forge_coverage(result.stdout)
                _log(
                    f"coverage: lines={cov.linePercent}% "
                    f"branches={cov.branchPercent}%"
                )
    else:
        _log(f"skipping forge coverage: {cov_limitation}")

    # ── bulloak .tree check ─────────────────────────────────────────────
    tree_files = _find_tree_files(repo)
    bulloak_missing: list[str] = []
    if tree_files and not skip_tools:
        bulloak_missing = _run_bulloak_check(repo, tree_files, output_dir)
    elif tree_files:
        _log(f"found {len(tree_files)} .tree files (skipping bulloak check)")

    # ── untested paths ──────────────────────────────────────────────────
    scope_contracts = _scope_contracts(repo, scope, fingerprint)
    if not scope_contracts and not zero_cov:
        # empty ≠ clean: with neither a contract list nor coverage data there is
        # nothing to judge, so record that `untestedPaths` is unknown rather
        # than letting `[]` read as "every contract is tested". (#3180)
        _log(
            "no in-scope contract list (fingerprint.scope.contracts and "
            "scope.inScope both empty) and no coverage data, so untestedPaths "
            "was not computed"
        )
    untested = _determine_untested(scope_contracts, zero_cov, scans)

    # ── formal spec / invariant artifact detection ──────────────────────
    formal_specs = _detect_formal_specs(repo)
    if formal_specs:
        _log(f"formal specs detected: {formal_specs}")
        save_raw(output_dir, "formal-specs", "\n".join(formal_specs))

    # ── build result ────────────────────────────────────────────────────
    ts = SuiteScan(
        testCount=total_tests,
        revertTestCount=total_reverts,
        invariantTestCount=total_invariants,
        forkTestCount=total_forks,
        testActors=unique_actors,
        categoriesTested=unique_categories,
        adversarialTestsExist=adversarial,
        testCoverage=cov,
        untestedPaths=untested,
        bulloakTreeFiles=len(tree_files),
        bulloakMissingBranches=bulloak_missing,
        formalSpecs=formal_specs,
        testsByFramework=tests_by_framework,
        coverageLimitation=(
            # "tests exist and cannot run" is not "no tests exist": the first
            # says install the dependencies and read the sponsor's own
            # assertions, the second says write tests. (#3563)
            cov_limitation + (
                f" ({total_tests} test case(s) were counted statically, so the "
                "suite exists whether or not it can execute)"
                if cov_limitation and total_tests else ""
            )
        ),
    )

    # Row 1.16: categories and untested paths from the test BODIES. Off without
    # TYPESAFE_API_KEY, so a keyless testScan is unchanged. (#3878)
    from audit_core.phases.p1_fingerprinting import jev_p1

    js = jev_p1.session(output_dir)
    if js.enabled and sol_scans:
        from audit_core.phases.p1_fingerprinting.test_scan_jev import apply_jev

        ts = apply_jev(
            js, repo, [s.path for s in sol_scans if (repo / s.path).is_file()],
            list(_CATEGORY_PATTERNS), scope_contracts, zero_cov, ts)
        js.flush()

    _log(
        f"done: {total_tests} tests, {total_reverts} revert, "
        f"{total_invariants} invariant, adversarial={adversarial}"
    )
    return ts


# ── Soroban / Rust test scanning ───────────────────────────────────────────

# `#[tokio::test]` only ever compiles on an `async fn`, so requiring `fn`
# immediately after the attribute list made the whole tokio alternative dead:
# every async integration test was invisible, and a crate whose tests are all
# tokio tests reported `testCount=0, adversarialTestsExist=False`, skewing
# `untestedPaths` toward "untested". Both regexes now tolerate the `pub` and
# `async` keywords, and the attribute may carry arguments
# (`#[tokio::test(flavor = "multi_thread")]`). (#3182, #3184)
_RS_FN_HEAD = r"\s*(?:#\[.*\]\s*)*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)"
_RS_TEST_FUNC = re.compile(r"#\[test\]" + _RS_FN_HEAD)
_RS_TOKIO_TEST = re.compile(r"#\[tokio::test[^\]]*\]" + _RS_FN_HEAD)
_RS_SHOULD_PANIC = re.compile(r"#\[should_panic")
_RS_EXPECTED_ERR = re.compile(r"(unwrap_err|is_err|assert!.*Err|expect_err)")
_RS_CFG_TEST = re.compile(r"#\[cfg\(test\)\]")
# The trailing `\b` after `proptest!` made the macro alternative dead — `!` is
# already a non-word char, so `proptest! {` / `proptest!(` never matched and a
# property-based Soroban suite reported `formalSpecs=[]` and lost its
# contribution to `adversarialTestsExist`. Surfaced by the first end-to-end
# test of this lane. (#2953)
_RS_PROPTEST = re.compile(r"\bproptest\s*!|#\[proptest\]")

# Matched against a test's *name* reduced to whitespace-joined word tokens (see
# `_match_rs_categories`), never against whole-file text, and every token is
# `\b`-anchored — the Rust twin of the Solidity fix in #3169. The old
# boundary-free alternations searched the whole file, and the Rust lane reads
# source files that merely *contain* a `#[cfg(test)]` module, so the contract
# body decided the categories: bare `unwrap` made "panic" fire on essentially
# every Rust file (one `.unwrap()` anywhere), and bare `auth` fired on the word
# "author" in a header comment. `categoriesTested` then told the auditor that
# panic behaviour and authorization are already covered when no such test
# exists, which suppresses those review lanes. `#[should_panic]` is kept as
# evidence for "panic" because it is a structural test attribute, not an
# incidental identifier. (#3186)
_RS_CATEGORY_PATTERNS: dict[str, re.Pattern] = {
    "overflow": re.compile(
        r"\b(?:(?:over|under)flows?|wrapping|saturating)\b", re.IGNORECASE
    ),
    "auth": re.compile(
        r"\b(?:auth|authori[sz]\w*|unauthori[sz]\w*|forbidden)\b", re.IGNORECASE
    ),
    "reentrancy": re.compile(r"\breentran(?:cy|t)\b", re.IGNORECASE),
    "rounding": re.compile(
        r"\b(?:rounding|precision|dust|truncat(?:e|ed|es|ion))\b", re.IGNORECASE
    ),
    "upgrade": re.compile(
        r"\b(?:upgrade(?:s|d|able|ability)?|wasm update|"
        r"update current contract)\b",
        re.IGNORECASE,
    ),
    "panic": re.compile(r"\bpanic(?:s|ked|king)?\b", re.IGNORECASE),
    "cross-contract": re.compile(
        r"\b(?:invoke contract|cross contract|inter contract)\b", re.IGNORECASE
    ),
}


def _match_rs_categories(
    test_names: list[str], *, should_panic_count: int = 0
) -> list[str]:
    """Security categories a Rust suite actually *tests*, from its test names.

    Mirrors `_match_categories` for the Solidity lane: each name is reduced to
    its ordered word tokens and joined with spaces, so `test_requires_auth` and
    `prop_deposit_never_overflows` are both matched by the same `\\b`-anchored
    patterns, while an identifier in the surrounding contract body no longer
    claims a category. A `#[should_panic]` test is a direct assertion about
    panic behaviour, so it still contributes "panic" on its own. (#3186)
    """
    cats: list[str] = []
    if test_names:
        haystack = "\n".join(" ".join(_camel_tokens(n)) for n in test_names)
        cats = [
            cat for cat, pat in _RS_CATEGORY_PATTERNS.items()
            if pat.search(haystack)
        ]
    if should_panic_count and "panic" not in cats:
        cats.append("panic")
    return cats


@dataclass
class _RsTestFileScan:
    path: str
    test_names: list[str] = field(default_factory=list)
    error_test_count: int = 0
    should_panic_count: int = 0
    has_proptest: bool = False
    categories: list[str] = field(default_factory=list)


def _scan_rs_test_file(fpath: Path, rel: str) -> _RsTestFileScan:
    """Extract test metadata from a single Rust test file."""
    try:
        content = fpath.read_text(errors="replace")
    except OSError:
        return _RsTestFileScan(path=rel)

    test_names = _RS_TEST_FUNC.findall(content) + _RS_TOKIO_TEST.findall(content)
    error_tests = len(_RS_EXPECTED_ERR.findall(content))
    should_panics = len(_RS_SHOULD_PANIC.findall(content))
    has_proptest = bool(_RS_PROPTEST.search(content))

    categories = _match_rs_categories(
        test_names, should_panic_count=should_panics
    )

    return _RsTestFileScan(
        path=rel,
        test_names=test_names,
        error_test_count=error_tests,
        should_panic_count=should_panics,
        has_proptest=has_proptest,
        categories=categories,
    )


# Build/vendored/dependency directories to skip when scanning a cargo
# workspace for inline test modules — avoids many full-file reads on
# vendored crates. (#1808)
_RS_PRUNE_DIRS = frozenset({
    "target", "node_modules", ".cargo", ".git", "vendor",
})


def _find_rs_test_files(repo: Path) -> list[Path]:
    """Collect Rust test files from test directories and inline test modules."""
    files: list[Path] = []
    seen: set[Path] = set()  # O(1) membership instead of O(n) list scan (#1808)

    def _add(path: Path) -> None:
        if path not in seen:
            seen.add(path)
            files.append(path)

    # Test directories
    for name in ("test", "tests", "t"):
        d = repo / name
        if d.is_dir():
            for rs in d.rglob("*.rs"):
                _add(rs)
    # Files containing #[cfg(test)] in source directories
    for rs_file in repo.rglob("*.rs"):
        parts = rs_file.relative_to(repo).parts
        if any(p in _RS_PRUNE_DIRS for p in parts):
            continue
        if rs_file in seen:
            continue
        try:
            text = rs_file.read_text(errors="replace")
        except OSError:
            continue
        # `_RS_TOKIO_TEST` joins the gate so a source file whose only tests are
        # async tokio tests, without a `#[cfg(test)]` module, is still
        # discovered. (#3182)
        if (
            _RS_CFG_TEST.search(text)
            or _RS_TEST_FUNC.search(text)
            or _RS_TOKIO_TEST.search(text)
        ):
            _add(rs_file)
    return sorted(files)


def _run_soroban_test_scan(
    repo: Path,
    scope: dict,
    fingerprint: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> SuiteScan:
    """Execute test scan for Soroban/Rust projects."""
    _log("soroban test scan")

    test_files = _find_rs_test_files(repo)
    _log(f"found {len(test_files)} Rust test files")

    # empty ≠ clean: the Rust lane emits `untestedPaths=[]` unconditionally —
    # it has no coverage source to judge against — so say so rather than let
    # the empty list read as "every contract is tested". (#3180)
    _log("untestedPaths not computed for the Rust lane (no coverage source)")

    scans: list[_RsTestFileScan] = []
    for fpath in test_files:
        try:
            rel = str(fpath.relative_to(repo))
        except ValueError:
            rel = fpath.name
        scans.append(_scan_rs_test_file(fpath, rel))

    total_tests = sum(len(s.test_names) for s in scans)
    total_errors = sum(s.error_test_count for s in scans)
    total_panics = sum(s.should_panic_count for s in scans)
    has_proptest = any(s.has_proptest for s in scans)

    all_categories: list[str] = []
    for s in scans:
        all_categories.extend(s.categories)
    unique_categories = sorted(set(all_categories))

    adversarial = total_errors > 0 or total_panics > 0 or has_proptest

    # Save raw
    test_func_lines = [
        f"{s.path}: {name}" for s in scans for name in s.test_names
    ]
    save_raw(output_dir, "rust-test-functions", "\n".join(test_func_lines))

    # Coverage via cargo-tarpaulin
    cov = SuiteCoverage()
    if not skip_tools and which("cargo"):
        _log("running cargo tarpaulin for coverage")
        result = run(
            ["cargo", "tarpaulin", "--out", "json", "--output-dir",
             str(output_dir or repo)],
            cwd=repo, timeout=600,
        )
        raw = (result.stdout or "") + (result.stderr or "")
        save_raw(output_dir, "cargo-tarpaulin", raw)
        # Parse tarpaulin summary from stdout
        cov_match = re.search(r"(\d+\.?\d*)% coverage", raw)
        if cov_match:
            cov.linePercent = float(cov_match.group(1))
            _log(f"coverage: {cov.linePercent}%")
    else:
        _log("skipping cargo coverage")

    ts = SuiteScan(
        testCount=total_tests,
        # `#[should_panic]` is the Rust negative-path idiom — the direct
        # analogue of `vm.expectRevert`. It was counted into the `adversarial`
        # boolean and then dropped, so a Soroban suite whose only failure tests
        # are `#[should_panic]` reported `revertTestCount=0` and p5/p7/p8
        # under-reported the adversarial surface. Mirrors the Solidity lane,
        # where `_REVERT_TEST` folds naming and `expectRevert` into one
        # count. (#2953)
        revertTestCount=total_errors + total_panics,
        invariantTestCount=0,
        forkTestCount=0,
        testActors=[],
        categoriesTested=unique_categories,
        adversarialTestsExist=adversarial,
        testCoverage=cov,
        untestedPaths=[],
        formalSpecs=["proptest property-based tests"] if has_proptest else [],
    )

    _log(
        f"done: {total_tests} tests, {total_errors} error tests, "
        f"{total_panics} should_panic, adversarial={adversarial}"
    )
    return ts
