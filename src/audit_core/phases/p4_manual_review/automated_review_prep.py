"""
Phase 4A — Automated Review Prep

Fully automated pre-computation before manual review:
  4A.1 — Transfer Site Mapping        (rg scan for token/ETH moves)
  4A.2 — Auth Surface Extraction      (Slither vars-and-auth / modifiers)
  4A.3 — Dependency CVE Scan          (npm audit, osv-scanner, cargo audit)
  4A.4 — Upgradeability Safety Check  (slither-check-upgradeability /
                                       update_current_contract_wasm scan)
  4A.5 — Gas / DoS Pattern Scan       (rg + heuristic patterns)

Soroban/Rust support: pass ``fingerprint={"framework": "soroban"}`` to
``run_automated_review_prep`` to activate the Rust/Soroban code paths
(token::Client scans, require_auth surface, cargo-audit, WASM upgrade
check, panic/unwrap DoS patterns).

→ writes ``review-prep.json``
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

from audit_core.jev import strip_empty_jev
from audit_core.models import (
    AuthEntry,
    CveFinding,
    GasPattern,
    LaneDecisionEntry,
    LaneRouting,
    ReviewPrep,
    TransferSite,
    UpgradeCheck,
)
from audit_core.phases.p0_scoping.scope_recon import is_npm_scope_dir
from audit_core.phases.p4_manual_review import jev_review
from audit_core.review_routing import lane_routing_block
from audit_core.runner import (
    log,
    run,
    save_raw,
    tool_skip_reason,
    which,
)
from audit_core.slither_multiroot import sweep_slither
from audit_core.sol_scope import (
    names_a_path,
    path_matches_scope_entry,
    scope_path_needles,
)

PHASE = "4A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────


def _sol_dirs(repo: Path) -> list[Path]:
    """Return existing Solidity source directories, or the repo root as fallback.

    Only four fixed directory names were consulted, so a layout that uses none of
    them (a monorepo's ``packages/*/contracts/``) produced an empty dir list: every
    ``.sol`` walker returned ``[]`` and 4A.1/4A.2/4A.5 reported a repo whose
    sources were never opened exactly as they report a genuinely clean one. Fall
    back to the repo root — the segment/filename exclusion in :func:`_sol_files`
    keeps ``lib``/``node_modules``/test trees out of a root-level walk. (#2443)
    """
    candidates = ["src", "contracts", "solidity", "protocol"]
    dirs = [repo / d for d in candidates if (repo / d).is_dir()]
    return dirs or [repo]


# Directory segments and filename markers that denote test / mock / vendored /
# build artifacts. The ``.sol`` walkers applied no exclusion at all — unlike the
# ``.rs`` sibling below and every other comparator in the codebase — so a
# Hardhat repo's ``contracts/test/mocks/MockToken.sol`` contributed mock transfer
# sites and mock unguarded writers to ``review-prep.json``, sending the reviewer
# into fixture code. Keyed on path segments and on the filename, mirroring the
# 4B gather in ``semi_automated_review``. (#2443)
_SOL_EXCLUDE_DIRS: frozenset[str] = frozenset({
    "test", "tests", "mock", "mocks", "mockups", "script", "scripts",
    "node_modules", "out", "cache", "artifacts", "coverage", "target",
    "lib", "forge-std", "ds-test",
})


def _out_of_scope_sol(rel_posix: str, scope: dict | None) -> bool:
    """Whether the ENGAGEMENT's own scope excludes *rel_posix*.

    4A walked `contracts/` under a directory-name heuristic alone and never
    consulted the scope Phase 0 established and the client signed off, so its
    file set could disagree with that scope and nothing surfaced the
    disagreement: on the target that reported this, 45 files against
    scope.json's 31, the 14 extra being stock OpenZeppelin vendored under an
    npm scope directory. Every 4A.1/4A.2/4A.5 row is a line a human then reads,
    so the cost is a reviewer sent into upstream library code. 4B has resolved
    from ``scope["inScope"]`` since #2376; 4A was handed the same ``scope``
    dict and used it only to choose the Soroban-vs-EVM code path.

    ``inScope``/``outOfScope`` are untrusted upstream input, so both go through
    the shared readers rather than a fresh substring test: `scope_path_needles`
    takes only the leading path token of an annotated entry, and
    `path_matches_scope_entry` anchors on segment boundaries (#3723). The
    "not listed in inScope" rule fires only off a list that actually names
    paths (`names_a_path`), because an inScope written as prose would otherwise
    drop every file and blank the review rather than narrow it. (#3773)
    """
    if not isinstance(scope, dict):
        return False
    out_scope = scope_path_needles(scope.get("outOfScope"))
    if any(path_matches_scope_entry(o, rel_posix) for o in out_scope):
        return True
    in_scope = scope_path_needles(scope.get("inScope"))
    if not any(names_a_path(entry) for entry in in_scope):
        return False
    return not any(path_matches_scope_entry(s, rel_posix) for s in in_scope)


def _is_excluded_sol(path: Path, repo: Path, scope: dict | None = None) -> bool:
    """True when *path* is a test/mock/vendored ``.sol`` file to be skipped. (#2443)

    Also drops what the engagement's *scope* excludes, when one is passed
    (#3773), and any file under an npm scope directory: `_SOL_EXCLUDE_DIRS` is
    a set of literal directory NAMES knowing only the `lib`/`node_modules`
    conventions, while an npm scope is a SHAPE (`@openzeppelin/`,
    `@layerzerolabs/`) that no fixed set can hold. That is the default layout
    of every explorer-sourced engagement, whose source unpacks under its own
    import paths. Same defect, same predicate as the p0 scope selector. (#3697)
    """
    try:
        parts = path.relative_to(repo).parts
    except ValueError:
        parts = path.parts
    for seg in parts[:-1]:                       # directory segments only
        if seg.lower() in _SOL_EXCLUDE_DIRS or is_npm_scope_dir(seg):
            return True
    if _out_of_scope_sol("/".join(parts), scope):
        return True
    name = path.name.lower()
    if "mock" in name:
        return True
    return name.endswith((".t.sol", ".spec.sol")) or ".test." in name


def _sol_files(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[Path]:
    """Sorted non-test/mock, in-scope ``.sol`` files under *dirs*, deduped.

    (#2443; *scope* since #3773)
    """
    seen: set[Path] = set()
    files: list[Path] = []
    for d in dirs:
        for f in sorted(d.rglob("*.sol")):
            if f in seen or _is_excluded_sol(f, repo, scope):
                continue
            seen.add(f)
            files.append(f)
    return files


def _rg_sol_globs() -> list[str]:
    """ripgrep glob args restricting a scan to non-test/mock ``.sol`` sources.

    Derived from the same ``_SOL_EXCLUDE_DIRS`` the Python walkers use, so the
    (default) rg path and the fallback see one file set; the filename markers are
    applied by the shared ``_is_excluded_sol`` post-filter on the parsed hits so
    there is exactly one place that decides what counts as a source. (#2443)

    The npm-scope shape (#3697) and the engagement scope (#3773) stay in that
    post-filter for the same reason: expressing them as globs would need a
    second, looser spelling of each rule (``!**/@*/**`` also excludes a
    directory named ``@``), and two spellings of one rule is how the rg and
    fallback paths came to disagree in the first place.
    """
    args = ["--glob", "*.sol"]
    for seg in sorted(_SOL_EXCLUDE_DIRS):
        args += ["--glob", f"!**/{seg}/**"]
    return args


def _log_if_no_sol_sources(
    repo: Path, dirs: list[Path], what: str, scope: dict | None = None,
) -> None:
    """Log when a scan read no sources, so empty is not mistaken for clean.

    4A.1/4A.2/4A.5 each return a plain list with no ``skippedReason`` field to
    carry "nothing was scanned", so "no Solidity sources found" was
    indistinguishable from "scanned and found nothing". Only consulted when the
    result is already empty, so the extra walk costs nothing on a real scan.
    (#2443)
    """
    if not _sol_files(repo, dirs, scope):
        _log(
            f"no Solidity sources found under {[str(d) for d in dirs]}, so "
            f"{what} read no files (empty result is 'not scanned', not 'clean')"
        )


def _rs_source_files(repo: Path) -> list[Path]:
    """Return non-test .rs files under the repo."""
    return sorted(
        p for p in repo.rglob("*.rs")
        if "target" not in p.parts
        and not any(seg in p.parts for seg in ("tests", "test"))
    )


def _strip_sol_comments(text: str) -> str:
    """Blank ``//`` line and ``/* */`` block comments in Solidity source.

    Comment characters are replaced with spaces (newlines preserved) rather than
    removed, so every byte/line offset is unchanged — brace-matching and 1-based
    line numbering stay valid — while a pattern that appears only inside a comment
    (a signature-tail ``/* onlyOwner */`` modifier, a commented ``selfdestruct(``
    or ``token.transferFrom(``) no longer matches. (#1918)

    A single-pass, string-literal-aware char scanner: ``//`` and ``/* */`` are
    treated as comments only when *not* inside a ``"``/``'`` literal (handling
    ``\\`` escapes), so a string such as ``"/*"`` no longer blanks the real code
    that follows it. Length-preserving — every replacement is a single space and
    newlines are never touched. (#1918)
    """
    out = list(text)
    n = len(text)
    i = 0
    in_line = False   # inside a // line comment
    in_block = False  # inside a /* */ block comment
    in_str = False    # inside a "..." / '...' literal
    quote = ""        # the opening quote char while in_str
    while i < n:
        c = text[i]
        if in_line:
            if c == "\n":
                in_line = False
            else:
                out[i] = " "
            i += 1
        elif in_block:
            if c == "*" and i + 1 < n and text[i + 1] == "/":
                out[i] = out[i + 1] = " "
                i += 2
                in_block = False
            else:
                if c != "\n":
                    out[i] = " "
                i += 1
        elif in_str:
            if c == "\\" and i + 1 < n:
                i += 2  # skip the escaped char
            elif c == quote:
                in_str = False
                i += 1
            else:
                i += 1
        elif c in ('"', "'"):
            in_str = True
            quote = c
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            out[i] = out[i + 1] = " "
            i += 2
            in_line = True
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            out[i] = out[i + 1] = " "
            i += 2
            in_block = True
        else:
            i += 1
    return "".join(out)


def _strip_line_comment(line: str) -> str:
    """Drop a trailing ``//`` line comment from a single source line.

    Used on the ripgrep paths (which see one line at a time) so a hit that lives
    only inside a line comment can be dropped, mirroring the whole-file
    comment-stripping the pure-Python paths perform. (#1918)

    ``line.find("//")`` knew nothing about string literals, so a line carrying a
    URL (``emit URI("https://api.x/"); selfdestruct(payable(o));``) was truncated
    at the ``//`` *inside the literal* and every genuine transfer/gas hit after it
    was silently dropped from the rg re-check. Delegate to the literal-aware
    scanner, which blanks only real comments — it replaces them with spaces
    rather than truncating, which is equivalent for the regex re-check both
    callers perform. (#2445)
    """
    return _strip_sol_comments(line)


def _stripped_source_line(
    full: Path, lineno: int, cache: dict[Path, list[str] | None],
) -> str | None:
    """Comment-blanked text of 1-based *lineno* in *full*, ``None`` if unreadable.

    The ripgrep paths see one matched line at a time, so they re-checked hits
    with ``_strip_line_comment`` — which removes a trailing ``//`` but knows
    nothing about ``/* … */``. A call living inside a block comment therefore
    survived on the (default) rg path while the pure-Python fallback dropped it,
    so the very same repo produced different transfer/gas sites depending only on
    whether ripgrep happened to be installed. Blank the whole file's comments
    once per scan and re-check the hit's own line instead;
    ``_strip_sol_comments`` preserves offsets, so 1-based numbering still lines
    up. Split on ``"\\n"`` only, matching rg's ``-n`` numbering. (#2395, #2397)
    """
    if full not in cache:
        try:
            text = full.read_text(errors="replace")
        except OSError:
            cache[full] = None
        else:
            cache[full] = _strip_sol_comments(text).split("\n")
    lines = cache[full]
    if lines is None or not 1 <= lineno <= len(lines):
        return None
    return lines[lineno - 1]


# ── 4A.1  Transfer Site Mapping ─────────────────────────────────────────

_TRANSFER_PATTERNS: list[tuple[str, str]] = [
    # Native ETH transfer takes a *single* argument (``payable(a).transfer(amt)``);
    # scoping to one argument stops a 2-arg ERC20 ``token.transfer(to, amount)``
    # from being double-labelled both ``native-transfer`` and ``ERC20-transfer``.
    # The two-arg ERC20 form is matched by its own pattern below. The single arg
    # may itself contain one level of nested parens
    # (``to.transfer(address(this).balance)``), so the arg body allows a balanced
    # ``(...)`` group; a *top-level* comma still blocks the match, keeping a 2-arg
    # ERC20 ``token.transfer(getR(), amount)`` out of the native bucket. (#1918)
    (r"\.transfer\s*\(\s*(?:[^,()]|\([^()]*\))+\)", "native-transfer"),
    (r"\.send\s*\(", "native-send"),
    (r"\.call\s*\{[^}]*value\s*:", "low-level-call-value"),
    (r"\btransferFrom\s*\(", "ERC20-transferFrom"),
    (r"\bsafeTransferFrom\s*\(", "ERC20-safeTransferFrom"),
    (r"\.safeTransfer\s*\(", "ERC20-safeTransfer"),
    # Two-arg ERC20 ``transfer``. The first argument gets the same balanced
    # ``(...)`` allowance the native arm above has: the old first-arg class
    # ``[^)]+`` could not cross the inner ``)`` of a cast or call, so an everyday
    # sweep/withdraw idiom (``token.transfer(address(this), bal)``,
    # ``token.transfer(owner(), amount)``) matched neither this pattern nor the
    # native one and produced *no* transfer site at all. Terminating at the
    # top-level comma (rather than demanding the closing paren) keeps a second
    # argument that itself contains parens in scope. (#2386, #2388)
    (r"\.transfer\s*\(\s*(?:[^,()]|\([^()]*\))+,", "ERC20-transfer"),
    # mint/burn: match the internal underscore form (``_mint``/``_burn``) *and*
    # the bare method-call form (``.mint(``/``.burn(``). External value-creation
    # calls such as ``IToken(a).mint(...)`` and the Soroban-style one-line
    # ``token.burn(...)`` omit the underscore, so requiring ``\b_`` silently
    # dropped every external/one-line mint & burn site. The leading dot keeps the
    # non-underscore branch scoped to call-sites, so ``function mint(`` definitions
    # and bare identifiers like ``mintedTotal`` are not falsely matched. (#1101)
    (r"\b_mint\s*\(|\.mint\s*\(", "mint"),
    (r"\b_safeMint\s*\(", "safe-mint"),
    (r"\b_burn\s*\(|\.burn\s*\(", "burn"),
]

# Soroban/Rust transfer patterns
_RS_TRANSFER_PATTERNS: list[tuple[str, str]] = [
    (r"token::Client.*\.transfer\s*\(", "SEP41-transfer"),
    (r"token::Client.*\.transfer_from\s*\(", "SEP41-transfer-from"),
    (r"token::Client.*\.burn\s*\(", "SEP41-burn"),
    (r"token::Client.*\.burn_from\s*\(", "SEP41-burn-from"),
    (r"token::Client.*\.mint\s*\(", "SEP41-mint"),
    (r"token::Client.*\.approve\s*\(", "SEP41-approve"),
    (r"env\.invoke_contract\b", "invoke-contract"),
    (r"\.transfer\(&env\b|\.transfer\(env\b", "SEP41-transfer"),
    (r"\bbalance\s*\+\s*=|\bbalance\s*-\s*=", "balance-mutation"),
]

# Every ``token::Client``-anchored pattern above needs the constructor on the
# *call's own line*, which only the chained one-liner
# ``token::Client::new(&env, &a).transfer(...)`` satisfies. The idiomatic Soroban
# shape binds the client to a local first and calls it on later lines, so a
# contract that plainly moves value produced zero ``transferSites`` — leaving
# 4A.1's value-flow map and 4B's ``untracedTransferSites`` empty. Record the
# local a *token* client is bound to and match the SEP-41 methods on it: the
# binding is what makes the call a token transfer, so tracking it keeps the
# signal sound instead of labelling every bare ``.transfer(`` in a Rust repo.
# (#2391, #2392)
_RS_CLIENT_BIND_RE = re.compile(
    r"\blet\s+(?:mut\s+)?(\w+)\s*(?::[^=]+)?=\s*"
    r"(?:\w+\s*::\s*)*(?:token\s*::\s*Client|TokenClient|StellarAssetClient)"
    r"\s*::\s*new\s*\(",
)

_RS_CLIENT_METHOD_LABELS: dict[str, str] = {
    "transfer": "SEP41-transfer",
    "transfer_from": "SEP41-transfer-from",
    "burn": "SEP41-burn",
    "burn_from": "SEP41-burn-from",
    "mint": "SEP41-mint",
    "approve": "SEP41-approve",
}

# Longest first so ``transfer_from``/``burn_from`` win over their prefixes.
_RS_CLIENT_METHOD_ALT = "|".join(
    sorted(_RS_CLIENT_METHOD_LABELS, key=len, reverse=True)
)


def _rs_bound_client_labels(line: str, bound: set[str]) -> list[str]:
    """SEP-41 labels for calls made on a local bound to a token client. (#2391)"""
    if not bound:
        return []
    names = "|".join(re.escape(n) for n in sorted(bound))
    # ``re`` caches compiled patterns internally, so the per-line lookup here is
    # a dict hit rather than a recompile.
    pattern = rf"\b(?:{names})\s*\.\s*(?P<m>{_RS_CLIENT_METHOD_ALT})\s*\("
    return [
        _RS_CLIENT_METHOD_LABELS[m.group("m")]
        for m in re.finditer(pattern, line)
    ]


def _resolve_is_soroban(
    fingerprint: dict | None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> bool:
    """Whether the target is a Soroban/Rust repo.

    ``framework`` is produced by P1 ``detect_framework`` and lives on
    ``environment.json`` (and ``scope.target``), *not* the ``Fingerprint``.
    Reading it off the fingerprint always came back empty, so ``is_soroban``
    was always False and every Soroban 4A path silently ran the EVM logic on a
    Rust repo.  Resolve environment first, then fingerprint, then
    ``scope.target.framework`` — consistent with the P1/P3 dispatchers. (#1077)
    """
    framework = (
        (environment or {}).get("framework")
        or (fingerprint or {}).get("framework")
        or (scope or {}).get("target", {}).get("framework")
        or ""
    ).lower()
    return "soroban" in framework


def scan_transfer_sites(
    repo: Path,
    *,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[TransferSite]:
    """4A.1 — Scan sources for token transfer call-sites.

    For Soroban repos scans ``.rs`` files for ``token::Client`` and
    ``invoke_contract`` patterns; for EVM repos scans ``.sol`` files.  The
    Soroban/EVM choice is resolved from ``environment``/``scope`` (where the
    framework actually lives), falling back to ``fingerprint``.
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    if is_soroban:
        sites = _scan_transfer_rs(repo)
        _log(f"found {len(sites)} transfer sites (Soroban)")
        return sites

    dirs = _sol_dirs(repo)
    if not skip_tools and which("rg"):
        sites = _scan_transfer_rg(repo, dirs, scope)
    else:
        sites = _scan_transfer_py(repo, dirs, scope)

    if not sites:
        _log_if_no_sol_sources(repo, dirs, "transfer-site scan", scope)
    _log(f"found {len(sites)} transfer sites")
    return sites


def _scan_transfer_rs(repo: Path) -> list[TransferSite]:
    """Scan Rust/.rs files for Soroban token transfer patterns."""
    sites: list[TransferSite] = []
    compiled = [(re.compile(p), t) for p, t in _RS_TRANSFER_PATTERNS]
    fn_re = re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(")

    for rs in _rs_source_files(repo):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(rs.relative_to(repo))
        except ValueError:
            rel = rs.name

        current_fn = ""
        # Locals bound to a token client, cleared at each function header — a
        # ``let`` binding is function-scoped, so a client bound in one function
        # must not credit a same-named local in the next. (#2391, #2392)
        bound: set[str] = set()
        # "\n" only — ``str.splitlines()`` also breaks on \f / \v / U+2028, which
        # shifts every later line number away from the real file. (#2452, #2454)
        for i, line in enumerate(text.split("\n"), 1):
            if _RS_ANY_FN_RE.search(line):
                bound = set()
            fm = fn_re.search(line)
            if fm:
                current_fn = fm.group(1)
            bm = _RS_CLIENT_BIND_RE.search(line)
            if bm:
                bound.add(bm.group(1))
            ttypes = [t for regex, t in compiled if regex.search(line)]
            ttypes.extend(_rs_bound_client_labels(line, bound))
            for ttype in ttypes:
                sites.append(TransferSite(
                    file=rel,
                    line=i,
                    function=current_fn,
                    transferType=ttype,
                    snippet=line.strip(),
                ))
    return _dedup_sites(sites)


def _rg_failed(returncode: int, pattern: str) -> bool:
    """Whether a ripgrep invocation errored, as opposed to simply not matching.

    rg exit codes: 0 = matches, 1 = no match, >=2 = error (bad regex, I/O).
    Collapsing ``rc != 0`` into "no match" silently dropped a whole pattern's
    findings whenever rg rejected the regex — e.g. a look-around the Rust engine
    can't compile. Log and treat rc>=2 as a real failure. (#1090)
    """
    if returncode >= 2:
        _log(f"rg failed (rc={returncode}) for pattern {pattern!r}")
        return True
    return False


def _scan_transfer_rg(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[TransferSite]:
    """Use ripgrep for fast multi-pattern scan."""
    sites: list[TransferSite] = []
    stripped: dict[Path, list[str] | None] = {}
    for pattern, ttype in _TRANSFER_PATTERNS:
        dir_args: list[str] = []
        for d in dirs:
            dir_args.append(str(d))
        if not dir_args:
            continue
        result = run(
            ["rg", "--no-heading", "-n"] + _rg_sol_globs() + ["-e", pattern]
            + dir_args,
            cwd=repo,
            timeout=30,
        )
        if _rg_failed(result.returncode, pattern):
            continue
        if result.returncode == 1 or not result.stdout:
            continue
        compiled = re.compile(pattern)
        for line in result.stdout.strip().splitlines():
            parsed = _parse_rg_line(line, ttype, repo)
            if not parsed:
                continue
            # Same test/mock/vendor exclusion the Python walker applies, so both
            # paths agree on what counts as a source file. (#2443)
            if _is_excluded_sol(repo / parsed.file, repo, scope):
                continue
            # Drop hits that live only inside a comment — the auth/value paths
            # are otherwise comment-stripped and must agree (#1918). Re-check
            # against the whole file's comment-blanked text so a ``/* … */``
            # block is dropped here too, exactly as ``_scan_transfer_py`` does;
            # fall back to the single-line strip when the file can't be re-read,
            # so an unreadable file degrades rather than losing the hit.
            # (#2395, #2397)
            probe = _stripped_source_line(repo / parsed.file, parsed.line, stripped)
            if probe is None:
                probe = _strip_line_comment(parsed.snippet)
            if not compiled.search(probe):
                continue
            sites.append(parsed)
    # ripgrep walks in parallel and was invoked without ``--sort``, so it emits
    # matches in thread-completion order: the very same tree produced
    # ``transferSites`` in a different order on every run, and in a different
    # order again from the sorted pure-Python fallback. Sort on the same key the
    # fallback's walk yields, so review-prep.json is reproducible and the two
    # paths agree. (#2447, #2449)
    sites.sort(key=lambda s: (s.file, s.line, s.transferType))
    return _resolve_functions(_dedup_sites(sites), repo)


def _resolve_functions(sites: list[TransferSite], repo: Path) -> list[TransferSite]:
    """Resolve enclosing function names for transfer sites via file read."""
    func_re = re.compile(r"function\s+(\w+)\s*\(")
    by_file: dict[str, list[TransferSite]] = {}
    for s in sites:
        by_file.setdefault(s.file, []).append(s)

    for fpath, file_sites in by_file.items():
        full = repo / fpath
        if not full.is_file():
            continue
        try:
            # Split on "\n" only — rg's ``-n`` numbers lines by "\n", whereas
            # ``str.splitlines()`` also breaks on form-feed (\f) / vertical-tab,
            # which would shift the numbering and misattribute a site's function
            # on any source containing those bytes. (#1918)
            lines = full.read_text(errors="replace").split("\n")
        except OSError:
            continue
        current_func = ""
        for i, raw_line in enumerate(lines, 1):
            fm = func_re.search(raw_line)
            if fm:
                current_func = fm.group(1)
            for s in file_sites:
                if s.line == i and not s.function:
                    s.function = current_func
    return sites


def _parse_rg_line(
    line: str, ttype: str, repo: Path,
) -> TransferSite | None:
    """Parse ``file:line:snippet`` from rg output."""
    m = re.match(r"^(.+?):(\d+):(.*)$", line)
    if not m:
        return None
    fpath, lineno, snippet = m.group(1), int(m.group(2)), m.group(3).strip()
    try:
        fpath = str(Path(fpath).relative_to(repo))
    except ValueError:
        pass
    return TransferSite(
        file=fpath, line=lineno, transferType=ttype, snippet=snippet,
    )


def _scan_transfer_py(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[TransferSite]:
    """Pure-Python fallback when rg is unavailable."""
    sites: list[TransferSite] = []
    compiled = [(re.compile(p), t) for p, t in _TRANSFER_PATTERNS]
    func_re = re.compile(r"function\s+(\w+)\s*\(")
    for sol in _sol_files(repo, dirs, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        # Blank comments so a commented-out transfer call is not reported as
        # a real site (line numbers preserved). (#1918)
        text = _strip_sol_comments(text)
        current_func = ""
        # Split on "\n" only — rg's ``-n`` numbers lines by "\n", whereas
        # ``str.splitlines()`` also breaks on form-feed / vertical-tab /
        # U+2028, which shifts every subsequent site's line number so the same
        # file reported different lines depending on whether rg was installed.
        # (#2452, #2454; matches ``_resolve_functions``)
        for i, raw_line in enumerate(text.split("\n"), 1):
            fm = func_re.search(raw_line)
            if fm:
                current_func = fm.group(1)
            for regex, ttype in compiled:
                if regex.search(raw_line):
                    try:
                        rel = str(sol.relative_to(repo))
                    except ValueError:
                        rel = sol.name
                    sites.append(TransferSite(
                        file=rel,
                        line=i,
                        function=current_func,
                        transferType=ttype,
                        snippet=raw_line.strip(),
                    ))
    # Same ordering key the rg path now sorts on, so the two agree exactly rather
    # than only as sets. (#2447, #2449)
    sites.sort(key=lambda s: (s.file, s.line, s.transferType))
    return _dedup_sites(sites)


def _dedup_sites(sites: list[TransferSite]) -> list[TransferSite]:
    seen: set[tuple[str, int, str]] = set()
    out: list[TransferSite] = []
    for s in sites:
        key = (s.file, s.line, s.transferType)
        if key not in seen:
            seen.add(key)
            out.append(s)
    return out


# ── 4A.2  Auth Surface Extraction ───────────────────────────────────────

# The signature tail stops at ``;`` as well as ``{``, mirroring ``_FUNC_SIG_RE``
# below. ``[^{]*`` matched ``;`` and newlines, so a body-less declaration
# (``function _authorizeUpgrade(address) internal virtual;``) swallowed the gap
# up to the *next* function's modifier: the unguarded declaration was reported as
# ``onlyOwner``-guarded and — ``finditer`` matches being non-overlapping — the
# genuinely guarded function vanished from the auth surface entirely (it also
# can't reappear via ``_scan_unguarded_writers``, which skips anything with a
# modifier). A real signature never contains a ``;`` between ``)`` and its body,
# so excluding it costs nothing. (#2398, #2400)
#
# The recognised access-control modifiers, now matched on their own against a
# function's signature tail. The old combined ``_MODIFIER_RE`` folded the
# function name and *one* modifier into a single match, so on a multiply-guarded
# function the greedy tail backtracked to the rightmost alternation hit and only
# that one was recorded: ``function pause() external onlyOwner whenNotPaused``
# came back as ``modifiers=['whenNotPaused']``. The AuthEntry then under-reported
# the real guard set — a reviewer reading the auth surface could not tell that an
# ownership guard sat alongside the pause guard — and the single non-overlapping
# match consumed the tail, so no second entry followed either. Read the whole
# signature tail once (via ``_FUNC_SIG_RE``, which already stops at ``{``/``;``)
# and collect *every* access-control token from it. (#2456)
_AUTH_MODIFIER_RE = re.compile(
    r"\b(onlyOwner|onlyRole|onlyAdmin|requiresAuth|auth|whenNotPaused"
    r"|initializer|reinitializer)\b",
)

# 4A.2 unguarded-writer detection (#1089). The documented output of 4A.2 is the
# set of *unguarded* state-writing functions, but ``_AUTH_MODIFIER_RE`` only
# matches functions that already carry a known modifier, so on its own it can
# never surface one. These patterns drive a complementary scan: for every function we
# read its signature tail (visibility / mutability / modifiers) and, when it is
# external/public, non-view/pure and modifier-free, check its body for a state
# write. Downstream 4B.4 turns such empty-``modifiers`` entries into
# ``unguardedStateWriters``.
#
# ``receive``/``fallback`` are declared *without* the ``function`` keyword, so the
# old ``function\s+(?P<name>\w+)`` prefix never matched them: their bodies were
# never inspected and a contract whose only state writes live in
# ``receive() external payable { fee = msg.value; }`` produced an empty auth
# surface — the most attacker-reachable entry points on the contract read as if
# they did not exist. They are matched as a second alternative, anchored to a
# declaration position (line start or after ``;``/``{``/``}``) so a *call*
# — ``_fallback();``, ``x.receive(...)``, ``if (receive(a)) { fee = 1; }`` —
# cannot be read as a declaration and fabricate an unguarded writer.
# ``constructor`` stays out: it runs once at deploy time, so flagging its writes
# would be noise. (#2457)
_FUNC_SIG_RE = re.compile(
    r"(?:function\s+(?P<name>\w+)|(?:^|[;{}])\s*(?P<special>receive|fallback))"
    r"\s*\([^)]*\)(?P<tail>[^{;]*)(?P<delim>[{;])",
    re.M,
)

# Tokens that may sit between the parameter list and the body without being an
# access-control modifier; any *other* identifier there is treated as one (so a
# custom modifier the hardcoded list omits still marks a function as guarded).
_FUNC_TAIL_KEYWORDS = frozenset({
    "public", "external", "internal", "private",
    "view", "pure", "payable", "virtual", "override", "returns",
})

# A state-mutating statement: assignment / compound-assignment (incl. shift
# assigns ``<<=`` / ``>>=``) / ++ / -- / delete / .push(/.pop( on a leading
# identifier (optionally indexed or a member), plus a bare-identifier *tuple*
# assignment ``(reserve0, reserve1) = (...)``. A local *declaration*
# (``uint x = …`` / ``(uint a, uint b) = …``) carries a type word before the
# name — an internal space the tuple/name element classes cannot span — so it
# never matches these leading-identifier forms. (#1918: tuple + shift added.)
_SOL_STATE_WRITE_RE = re.compile(
    r"^\s*(?:"
    r"delete\s+(?P<del>\w+)"
    r"|(?P<push>\w+)(?:\[[^\]]*\]|\.\w+)*\.(?:push|pop)\s*\("
    r"|\(\s*(?P<tuple>[\w\[\].]*\s*(?:,\s*[\w\[\].]*\s*)+)\)\s*=(?!=)"
    r"|(?P<name>\w+)(?:\[[^\]]*\]|\.\w+)*\s*(?:<<=|>>=|[-+*/%|&^]?=(?!=)|\+\+|--)"
    r")",
)

# Rust: pub fn that calls require_auth
_RS_REQUIRE_AUTH_RE = re.compile(r"\brequire_auth\s*\(")
_RS_PUB_FN_RE = re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(")
# Any-visibility fn header — used to clamp a forward window to the *next*
# function of ANY visibility. A private ``fn`` following a getter also ends the
# window, so its state writes aren't miscredited to the getter (which would then
# be wrongly surfaced as an unguarded writer). ``pub fn name(`` contains
# ``fn name(``, so a following pub fn still ends the window. (#1918)
_RS_ANY_FN_RE = re.compile(r"\bfn\s+\w+\s*[(<]")

# Soroban state-write signals: a set/update/remove/bump on a storage handle —
# ``env.storage().persistent().set(...)``, ``instance()/temporary().set(...)``,
# a bare ``storage().set(...)``, or a ``balance += / -=`` map mutation. Read
# accessors (``.get(...)`` / ``.has(...)``) are deliberately NOT matched, so a
# getter registers no write and is not surfaced as an unguarded writer. The EVM
# ``_scan_unguarded_writers`` path already gates on visibility + state-write;
# this gives the Rust/slither auth paths the same gate. (#1918)
_RS_STATE_WRITE_RE = re.compile(
    r"\.storage\s*\(\s*\)"
    r"(?:\s*\.\s*(?:instance|persistent|temporary)\s*\(\s*\))?"
    r"\s*\.\s*(?:set|update|remove|bump|extend_ttl)\s*\("
    r"|\b(?:instance|persistent|temporary)\s*\(\s*\)\s*\."
    r"\s*(?:set|update|remove|bump|extend_ttl)\s*\("
    r"|\bstorage\s*\(\s*\)\s*\.\s*(?:set|update|remove)\s*\("
    r"|\bbalance\w*\s*[-+]="
)


def extract_auth_surface(
    repo: Path,
    *,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[AuthEntry]:
    """4A.2 — Extract functions with access-control modifiers.

    For Soroban repos scans ``.rs`` files for ``pub fn`` entries and
    whether each calls ``require_auth``.  For Solidity repos uses Slither
    or a regex fallback.
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    if is_soroban:
        entries = _auth_rs(repo)
        _log(f"found {len(entries)} auth-surface entries (Soroban)")
        return entries

    entries = []
    dirs = _sol_dirs(repo)

    if not skip_tools and which("slither"):
        entries = _auth_slither(repo, dirs, scope)

    if not entries:
        entries = _auth_py(repo, dirs, scope)

    if not entries:
        _log_if_no_sol_sources(repo, dirs, "auth-surface extraction", scope)
    _log(f"found {len(entries)} auth-gated functions")
    return entries


def _rs_fn_end(lines: list[str], start: int) -> int:
    """Index (exclusive) of the line ending the ``fn`` beginning at ``start``.

    Returns the index of the next ``fn`` declaration of *any* visibility, or
    ``len(lines)`` when none follows — so a forward auth / state-write window can
    be clamped to the enclosing function and never leak a neighbour's
    ``require_auth`` or write into it (the false-negative class fixed for
    ``_wasm_upgrade_check`` in #1100). Clamping on any-visibility ``fn`` (not only
    ``pub fn``) stops a private helper's storage write from being miscredited to a
    getter above it. A following ``pub fn name(`` still ends the window because it
    contains ``fn name(``. (#1918)
    """
    for j in range(start + 1, len(lines)):
        if _RS_ANY_FN_RE.search(lines[j]):
            return j
    return len(lines)


def _rs_write_target(line: str) -> str:
    """Best-effort variable/key name written by a Soroban state-write ``line``."""
    m = re.search(
        r"\.\s*(?:set|update|remove|bump|extend_ttl)\s*\(\s*&?([A-Za-z_]\w*)",
        line,
    )
    if m:
        return m.group(1)
    m = re.search(r"\b(balance\w*)\s*[-+]=", line)
    if m:
        return m.group(1)
    return ""


# How far past a matched storage write to look for the key it writes. The chain
# ``.set(`` ends the match, so the argument — possibly on the *next* line after
# rustfmt wrapped it — sits just beyond it. (#2402)
_RS_WRITE_ARG_SPAN = 80


def _rs_state_vars_written(window: list[str]) -> list[str]:
    """Distinct Soroban storage keys / balance vars written within ``window``.

    Uses the storage-write detector (``storage().set()`` etc.), so a read-only
    getter yields no writes and is not later surfaced as an unguarded writer. (#1918)

    Matched against the *joined* window rather than line by line. The detector's
    ``\\s*`` separators already span newlines, but a per-line scan can never see
    a rustfmt-wrapped chain (``env.storage()`` / ``.instance()`` /
    ``.set(&DataKey::Admin, …)`` on three lines): a ``pub fn`` whose writes are
    all wrapped registered zero writes, so ``_auth_rs`` classified it as a
    read-only getter and dropped it — losing exactly the unguarded admin setter
    4A.2 exists to surface. ``\\s*`` matches only whitespace, so joining cannot
    let a match straddle an intervening statement. (#2402)
    """
    joined = "\n".join(window)
    written: list[str] = []
    for m in _RS_STATE_WRITE_RE.finditer(joined):
        # The ``balance -=`` form carries its own target; the storage-chain forms
        # end at the ``(``, so read the key from a bounded tail after the match.
        key = (
            _rs_write_target(m.group(0))
            or _rs_write_target(joined[m.start():m.end() + _RS_WRITE_ARG_SPAN])
            or "storage-write"
        )
        if key not in written:
            written.append(key)
    return written


def _auth_rs(repo: Path) -> list[AuthEntry]:
    """Scan .rs files for ``pub fn`` and classify guarded / unguarded-writer.

    Mirrors the EVM auth surface (#1089/#1918):

      * a ``pub fn`` calling ``require_auth`` → emitted guarded
        (``modifiers=["require_auth"]``);
      * a ``pub fn`` that writes Soroban state (``storage().set()`` …) *without*
        ``require_auth`` → surfaced as an unguarded writer (empty ``modifiers``);
      * a read-only getter (no state write, no auth) → **not** emitted, so Soroban
        getters (``get_balance``) no longer flood 4B.4's ``unguardedStateWriters``.

    The body window is clamped to the next ``pub fn`` via ``_rs_fn_end`` so a
    neighbour's ``require_auth`` / state write can't be miscredited. (#1918)
    """
    entries: list[AuthEntry] = []
    # Header only: requiring the closing paren on the same line dropped every
    # rustfmt-wrapped `pub fn` (params on their own lines) — emitted neither as
    # guarded nor as an unguarded storage writer. `pub(crate) fn` is matched too.
    # The body window still comes from `_rs_fn_end`. (#2348)
    fn_body_re = re.compile(r"pub(?:\s*\([^)]*\)|\s+\w+)?\s+fn\s+(\w+)\s*\(")

    for rs in _rs_source_files(repo):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(rs.relative_to(repo))
        except ValueError:
            rel = rs.name

        # "\n" only, so a \f / \v in the source cannot shift the window a
        # function's auth / state writes are read from. (#2452, #2454)
        lines = text.split("\n")
        i = 0
        while i < len(lines):
            m = fn_body_re.search(lines[i])
            if not m:
                i += 1
                continue
            fn_name = m.group(1)
            end = _rs_fn_end(lines, i)          # clamp to enclosing function
            window = lines[i:end]
            has_auth = bool(_RS_REQUIRE_AUTH_RE.search("\n".join(window)))
            state_vars = _rs_state_vars_written(window)
            if has_auth:
                entries.append(AuthEntry(
                    file=rel, function=fn_name,
                    modifiers=["require_auth"],
                    stateVarsWritten=state_vars[:5],
                ))
            elif state_vars:
                # Unguarded Soroban state writer — the missing-require_auth bug
                # 4A.2 exists to surface (empty modifiers → 4B.4 flags it).
                entries.append(AuthEntry(
                    file=rel, function=fn_name,
                    modifiers=[],
                    stateVarsWritten=state_vars[:5],
                ))
            # else: read-only getter with no auth — skip (do not flood 4B.4).
            i = end if end > i else i + 1

    return entries


def _auth_slither(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[AuthEntry]:
    """Use ``slither . --print vars-and-auth`` for precise extraction.

    slither is pointed at the whole project, so its elements are filtered
    through the same ``_is_excluded_sol`` the walkers and the rg paths apply
    (#2443) — without it 4A.2 was the one path in 4A that reported test, mock,
    vendored and out-of-scope functions, and it is the *preferred* path
    whenever slither is installed, so the artefact a reviewer reads carried
    them on exactly the runs the fallback would have dropped them. (#3773)
    """
    # Once per Solidity project root, not once per repo. `slither .` with
    # cwd=repo is a single compilation unit and a staged multi-project target
    # has none: on the 26-root explorer-export target that reported this,
    # crytic-compile found no build system at the repo root, slither exited
    # non-zero and this returned [] — so 4A.2, which the docstring calls the
    # PREFERRED auth-extraction path whenever slither is installed, silently
    # handed the whole job back to the regex fallback with nothing recording
    # that it had. Per root, with the per-file fallback inside a root that
    # compiles nothing. (#3774)
    sweep = sweep_slither(
        repo, ["--print", "vars-and-auth"],
        json_raw_name="slither-vars-and-auth", timeout=120,
    )
    if sweep.coverageLimitation:
        _log(f"4A.2 vars-and-auth: {sweep.coverageLimitation}")
    if not sweep.produced:
        return []

    entries: list[AuthEntry] = []
    seen: set[tuple[str, str]] = set()
    for unit in sweep.units:
        try:
            data = json.loads(unit.jsonText or "{}")
        except json.JSONDecodeError:
            continue
        for printer in data.get("results", {}).get("printers", []):
            for elem in printer.get("additional_fields", {}).get("elements", []):
                if not isinstance(elem, dict):
                    continue
                func = elem.get("name", "")
                mods = [
                    m.get("name", "") for m in elem.get("modifiers", [])
                    if isinstance(m, dict)
                ]
                svars = [
                    v.get("name", "")
                    for v in elem.get("state_variables_written", [])
                    if isinstance(v, dict)
                ]
                src = elem.get("source_mapping", {})
                # slither reports the path relative to the root it ran from;
                # `_is_excluded_sol` and every reviewer resolve it against the
                # repo, and `contracts/core/Vault.sol` exists under several of
                # the 26 roots. Anchor before either is asked. (#3774)
                fname = unit.anchor(
                    src.get("filename_relative", "")
                    if isinstance(src, dict) else ""
                )
                if not func:
                    continue
                if fname and _is_excluded_sol(repo / fname, repo, scope):
                    continue
                # A per-file unit inlines its imports, so a base contract's
                # functions are printed by every unit that imports it.
                key = (fname, func)
                if key in seen:
                    continue
                if mods:
                    # Guarded function — always surfaced with its modifier(s).
                    seen.add(key)
                    entries.append(AuthEntry(
                        file=fname, function=func,
                        modifiers=mods, stateVarsWritten=svars,
                    ))
                    continue
                # No modifier: surface as an unguarded writer *only* when it
                # truly writes state and is externally reachable — mirroring the
                # EVM ``_scan_unguarded_writers`` gate so a view/getter that
                # writes nothing does not flood 4B.4's
                # ``unguardedStateWriters``. (#1918)
                visibility = str(elem.get("visibility") or "").lower()
                externally_reachable = visibility in ("", "public", "external")
                if svars and externally_reachable:
                    seen.add(key)
                    entries.append(AuthEntry(
                        file=fname, function=func,
                        modifiers=[], stateVarsWritten=svars,
                    ))
    return entries


def _blank_sol_literals(text: str) -> str:
    """Blank the *contents* of Solidity string/char literals, length-preserving.

    ``_strip_sol_comments`` is literal-aware but deliberately leaves literal
    contents intact, so an unbalanced brace inside a string (``require(x, "bad }
    addr")``) survives into the brace matcher and moves the computed end of a
    function body — truncating it (losing that function's real unguarded state
    write) or extending it into the next function (crediting a neighbour's write
    to it). Blanking is length-preserving, so offsets computed against the result
    stay valid against the original. (#2350)
    """
    out = list(text)
    i, n = 0, len(text)
    quote = ""
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                # Escape: blank both the backslash and the escaped char.
                out[i] = " "
                if i + 1 < n and text[i + 1] != "\n":
                    out[i + 1] = " "
                i += 2
                continue
            if c == quote:
                quote = ""
            elif c != "\n":
                out[i] = " "
        elif c in ('"', "'"):
            quote = c
        i += 1
    return "".join(out)


def _matching_brace(scan: str, brace_idx: int) -> int:
    """Index of the ``}`` closing ``scan[brace_idx] == '{'``, or ``len(scan)``.

    *scan* must already be literal-blanked. Split out of ``_function_body`` so
    the 4A.5 loop-body walk shares one brace matcher. (#2350, #2414)
    """
    depth = 0
    for i in range(brace_idx, len(scan)):
        c = scan[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(scan)


def _function_body(text: str, brace_idx: int) -> str:
    """Return the brace-matched body beginning at ``text[brace_idx] == '{'``.

    Brace matching runs over a literal-blanked copy so a ``{``/``}`` inside a
    string literal cannot move the body boundary; the slice is taken from the
    original text, which the length-preserving blanking keeps aligned. (#2350)
    """
    end = _matching_brace(_blank_sol_literals(text), brace_idx)
    return text[brace_idx + 1:end]


def _parse_signature_tail(tail: str) -> tuple[bool, bool, list[str]]:
    """Parse the text between a function's parameter list and its body.

    Returns ``(is_external_or_public, is_view_or_pure, modifiers)``. ``modifiers``
    lists every non-keyword token — custom modifiers included — so a function
    guarded by a modifier the hardcoded ``_AUTH_MODIFIER_RE`` list omits is still
    counted as guarded rather than mis-flagged as unguarded.
    """
    # Drop returns(...)/override(...) argument lists so their inner type tokens
    # aren't mistaken for modifiers.
    cleaned = re.sub(r"\b(returns|override)\s*\([^)]*\)", r" \1 ", tail)
    is_ext_pub = bool(re.search(r"\b(external|public)\b", cleaned))
    is_view_pure = bool(re.search(r"\b(view|pure)\b", cleaned))
    modifiers = [
        tok.group(1)
        for tok in re.finditer(r"([A-Za-z_]\w*)\s*(?:\([^)]*\))?", cleaned)
        if tok.group(1) not in _FUNC_TAIL_KEYWORDS
    ]
    return is_ext_pub, is_view_pure, modifiers


# Splits a line into statement fragments so a write is recognised even when it
# is not the first token on its line. `_SOL_STATE_WRITE_RE` is `^\s*`-anchored,
# so `if (c) x = 1;`, a one-line `unchecked { total += v; }` and `} else { fee =
# 1; }` were all invisible — and since `_scan_unguarded_writers` only emits an
# AuthEntry when `written` is non-empty, a function whose writes all take those
# forms disappeared from the auth surface entirely. (#2346)
_STMT_SPLIT_RE = re.compile(r"[;{}]")


# Declarations *inside* a function body: `uint256 r;`, `uint256[] memory tmp =
# …`, `address payable to = …`. A write to one of these is a local write, not a
# state write.
_LOCAL_DECL_RE = re.compile(
    r"^\s*(?:mapping\s*\([^;]*?\)|[A-Za-z_]\w*(?:\.\w+)?(?:\[[^\]]*\])*)"
    r"(?:\s+(?:memory|storage|calldata|payable))*"
    r"\s+([A-Za-z_]\w*)\s*(?:=|;|$)",
)


def _local_names(body: str, signature: str = "") -> set[str]:
    """Identifiers that are local to a function: body declarations, parameters
    and named return values.

    `_state_vars_written` has no notion of which identifiers are state
    variables, so assignments to locals and named returns were counted as state
    writes and the enclosing external non-view function was emitted as an
    `unguardedStateWriters` entry on fabricated evidence (`quote()` writing only
    `r` and `tmp`). Excluding *locals* is the sound direction: requiring
    membership in the contract's own state-var set would instead drop genuine
    unguarded writers on any contract that inherits its state. (#2352)
    """
    names: set[str] = set()
    for line in body.splitlines():
        for frag in _STMT_SPLIT_RE.split(line):
            dm = _LOCAL_DECL_RE.match(frag)
            if dm:
                names.add(dm.group(1))
    # Parameters and named return values from the signature tail.
    for group in re.findall(r"\(([^)]*)\)", signature or ""):
        for part in group.split(","):
            pm = re.match(
                r"\s*[A-Za-z_]\w*(?:\[[^\]]*\])*"
                r"(?:\s+(?:memory|storage|calldata|payable|indexed))*"
                r"\s+([A-Za-z_]\w*)\s*$",
                part,
            )
            if pm:
                names.add(pm.group(1))
    return names


def _state_vars_written(body: str, signature: str = "") -> list[str]:
    """Best-effort list of distinct state variables assigned in a function body.

    Identifiers declared locally in *body* — and, when *signature* is given, the
    function's parameters and named return values — are excluded, so locals stop
    producing fabricated unguarded-writer evidence. (#2346, #2352)
    """
    written: list[str] = []
    for line in body.splitlines():
        for frag in _STMT_SPLIT_RE.split(line):
            _collect_writes(frag, written)
    locals_ = _local_names(body, signature)
    return [w for w in written if w not in locals_]


# A braceless control-flow header preceding the write on the same line:
# `if (c) x = 1;`, `else if (c) x = 1;`, `for (...) total += 1;`. Splitting on
# `;{}` alone leaves the header attached, and the anchored write pattern cannot
# see past it. (#2346)
_CTRL_PREFIX_RE = re.compile(
    r"^\s*(?:\}\s*)?(?:else\s+)?(?:if|for|while|do)\s*\([^)]*\)\s*"
    r"|^\s*(?:\}\s*)?(?:else|do|unchecked|try)\b\s*",
)
_CTRL_KEYWORD_RE = re.compile(r"^\s*(?:\}\s*)?(?:else\s+)?(?:if|for|while|do)\b")


def _write_candidates(fragment: str):
    """The fragment, plus the tails left after stripping a control-flow header."""
    yield fragment
    prev, cur = None, fragment
    while cur != prev:
        prev = cur
        cur = _CTRL_PREFIX_RE.sub("", cur, count=1)
        if cur != prev:
            yield cur
    # `for (uint i; i < n; ++i) total += 1` — the header's own `;`s survive the
    # statement split, so fall back to whatever follows its last `)`. Tried
    # last, after the whole fragment, so a tuple assignment still matches first.
    if ")" in fragment:
        yield fragment[fragment.rindex(")") + 1:]


def _collect_writes(fragment: str, written: list[str]) -> None:
    """Append the state-write targets in one statement *fragment* to *written*."""
    for candidate in _write_candidates(fragment):
        m = _SOL_STATE_WRITE_RE.match(candidate)
        if not m:
            continue
        tup = m.group("tuple")
        if tup:
            # A tuple assignment ``(reserve0, reserve1) = (...)`` writes each
            # left-hand element; take the base identifier of each. (#1918)
            for part in tup.split(","):
                pm = re.match(r"\s*([A-Za-z_]\w*)", part)
                if pm and pm.group(1) not in written:
                    written.append(pm.group(1))
            continue
        base = m.group("del") or m.group("push") or m.group("name")
        if base and base not in written:
            written.append(base)


def _sig_name(m: re.Match) -> str:
    """The declared name of a ``_FUNC_SIG_RE`` match.

    ``name`` is unset on the ``receive``/``fallback`` alternative, which carries
    its name in ``special`` instead. (#2457)
    """
    return m.group("name") or m.group("special")


def _guarded_functions(text: str, rel: str) -> list[AuthEntry]:
    """Functions carrying a known access-control modifier, with the *full* list.

    One entry per function, its ``modifiers`` holding every recognised token on
    the signature tail in source order (duplicates collapsed) — where the old
    single combined regex reported only the last one it backtracked to. (#2456)
    """
    out: list[AuthEntry] = []
    for m in _FUNC_SIG_RE.finditer(text):
        mods: list[str] = []
        for mod in _AUTH_MODIFIER_RE.findall(m.group("tail")):
            if mod not in mods:
                mods.append(mod)
        if mods:
            out.append(AuthEntry(file=rel, function=_sig_name(m), modifiers=mods))
    return out


def _scan_unguarded_writers(text: str, rel: str) -> list[AuthEntry]:
    """External/public state-writing functions with no modifier (#1089).

    These are the unguarded writers 4A.2 exists to surface; view/pure and
    already-guarded functions are skipped.
    """
    out: list[AuthEntry] = []
    for m in _FUNC_SIG_RE.finditer(text):
        if m.group("delim") != "{":
            continue  # interface / abstract declaration — no body to inspect
        is_ext_pub, is_view_pure, modifiers = _parse_signature_tail(m.group("tail"))
        # ``receive``/``fallback`` are externally reachable by definition, so they
        # count as external even when the tail spells it differently (or not at
        # all, as in pre-0.8 sources). (#2457)
        if m.group("special"):
            is_ext_pub = True
        if not is_ext_pub or is_view_pure or modifiers:
            continue
        # m.group(0) carries the parameter list and the signature tail, so the
        # function's params and named returns are excluded as locals. (#2352)
        written = _state_vars_written(_function_body(text, m.end() - 1), m.group(0))
        if written:
            out.append(AuthEntry(
                file=rel,
                function=_sig_name(m),
                modifiers=[],
                stateVarsWritten=written[:5],
            ))
    return out


def _auth_py(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[AuthEntry]:
    """Pure-Python fallback for 4A.2 auth-surface extraction.

    Emits both halves of the auth surface so 4B can tell them apart:
      * functions carrying a known access-control modifier (``modifiers`` set);
      * external/public functions that write state with **no** modifier — the
        *unguarded* writers 4A.2 exists to surface (#1089), as entries with an
        empty ``modifiers`` list. Before #1089 only the first half was produced,
        so 4B.4's ``unguardedStateWriters`` was always empty. Guarded, view and
        pure functions are never flagged unguarded.
    """
    entries: list[AuthEntry] = []
    for sol in _sol_files(repo, dirs, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name
        # Blank comments before modifier extraction so a signature-tail
        # comment (``external /* TODO onlyOwner */``) is not read as a
        # modifier — which would fabricate a guard and hide the unguarded
        # writer. Blanking preserves offsets, so brace-matching in
        # ``_scan_unguarded_writers`` stays valid. (#1918)
        text = _strip_sol_comments(text)
        entries.extend(_guarded_functions(text, rel))
        entries.extend(_scan_unguarded_writers(text, rel))
    return entries


# ── 4A.3  Dependency CVE Scan ───────────────────────────────────────────


# The manifests that make a dependency CVE scan applicable at all. A repo with
# none of them has no dependency tree to scan — genuinely N/A, not a skip, so it
# earns no note. (#2410)
_CVE_MANIFESTS: tuple[str, ...] = (
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
    "Cargo.lock", "Cargo.toml", "go.mod", "requirements.txt", "Gemfile.lock",
)


def _cve_project_root(repo: Path) -> Path:
    """The directory whose manifests describe the target's dependencies.

    A monorepo or a contest snapshot puts `package.json` one level down, and the
    scanners were pointed at the repo root regardless. (#3406, #3421)
    """
    from audit_core.phases.p0_scoping.scope_recon import find_project_root

    return find_project_root(Path(repo))[0]


def _declared_manifests(root: Path) -> list[Path]:
    """The dependency manifests the project itself declares, at *root* only."""
    return [root / m for m in _CVE_MANIFESTS if (root / m).is_file()]


def scan_dependency_cves(
    repo: Path, *, skip_tools: bool = False,
) -> list[CveFinding]:
    """4A.3 — Check dependencies for known CVEs.

    Runs ``npm audit`` (if ``package.json`` present), ``cargo audit``
    (if ``Cargo.lock`` present), and ``osv-scanner`` against the manifests the
    project *declares*.

    ``osv-scanner --recursive <repo>`` walks the whole tree, which on a Hardhat
    repo means `node_modules`: a 6-file, 520-LoC target came back with 1134 CVE
    entries. That is not a dependency-vulnerability surface, it is the
    dependency tree of the dependency tree — unusable as a review input, and any
    consumer counting the field reads the target as enormous. Scanning the
    declared manifests instead is the same source-of-truth discipline the
    Solidity producers already follow. (#3421, same class as #3415)
    """
    if skip_tools:
        return []

    root = _cve_project_root(Path(repo))
    findings: list[CveFinding] = []

    # npm audit
    if (root / "package.json").exists() and which("npm"):
        findings.extend(_npm_audit(root))

    # cargo audit
    if (root / "Cargo.lock").exists() and which("cargo-audit"):
        findings.extend(_cargo_audit(root))

    # osv-scanner
    if which("osv-scanner"):
        findings.extend(_osv_scan(root, _declared_manifests(root)))

    _log(f"found {len(findings)} CVE findings")
    return findings


def dependency_cve_skips(repo: Path, *, skip_tools: bool = False) -> list[str]:
    """Why 4A.3 could not scan — one entry per CVE scanner that did not run.

    ``scan_dependency_cves`` returns ``[]`` both when no scanner is installed and
    when the dependency tree is genuinely clean, and neither ``ReviewPrep``,
    ``notes`` nor the renderer could tell the two apart — so an entirely
    unscanned dependency lane rendered exactly like a cleared one and could not
    be reconciled as "skipped". Empty ≠ clean: ``run_automated_review_prep``
    folds these into ``ReviewPrep.notes``, which ``_render_review_prep`` prints.
    ``npm``/``cargo-audit`` are only reported when their own manifest is present;
    ``osv-scanner`` covers every ecosystem, so it applies to any manifest. (#2410)
    """
    root = _cve_project_root(Path(repo))
    applicable = (
        ("npm", (root / "package.json").exists()),
        ("cargo-audit", (root / "Cargo.lock").exists()),
        ("osv-scanner", any((root / m).exists() for m in _CVE_MANIFESTS)),
    )
    reasons: list[str] = []
    for binary, applies in applicable:
        if not applies:
            continue
        why = tool_skip_reason(binary, skip_tools=skip_tools)
        if why:
            reasons.append(f"{binary}: {why}")
    return reasons


def _cve_scan_note(skips: list[str]) -> str:
    """The ``notes`` line recording an unscanned/partly-scanned 4A.3 lane. (#2410)"""
    return (
        "4A.3 dependency CVE scan incomplete: " + "; ".join(skips)
        + ". An empty CVE list is NOT a clean dependency tree."
    )


def _npm_audit(repo: Path) -> list[CveFinding]:
    result = run(
        ["npm", "audit", "--json"], cwd=repo, timeout=60,
    )
    if not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    findings: list[CveFinding] = []
    vulns = data.get("vulnerabilities") or {}
    for pkg_name, info in vulns.items():
        if not isinstance(info, dict):
            continue
        # ``.get(k, default)`` only covers an ABSENT key: a present-but-null
        # ``via`` yielded None and iterating it raised TypeError straight out of
        # ``scan_dependency_cves``, taking every other scanner's findings with
        # it. Coalesce, as ``_osv_scan``/``_cargo_audit`` already do. (#2412)
        for via in info.get("via") or []:
            if isinstance(via, dict):
                findings.append(CveFinding(
                    package=pkg_name,
                    version=info.get("range", ""),
                    cve=via.get("url", ""),
                    severity=via.get("severity") or info.get("severity") or "",
                    description=via.get("title", ""),
                    source="npm-audit",
                ))
    return findings


def _osv_scan(repo: Path, manifests: list[Path] | None = None) -> list[CveFinding]:
    """Scan the declared manifests, or nothing.

    *manifests* is the project's own lockfiles/manifests. With none there is
    nothing in scope to scan, and recursing the tree instead is what produced
    1134 findings for a 6-file target. (#3421)
    """
    if manifests is None:
        manifests = _declared_manifests(Path(repo))
    if not manifests:
        _log("osv-scanner: no dependency manifest at the project root, nothing "
             "in scope to scan")
        return []
    cmd = ["osv-scanner", "--json"]
    for manifest in manifests:
        cmd.append(f"--lockfile={manifest}")
    result = run(cmd, cwd=repo, timeout=60)
    if not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    findings: list[CveFinding] = []
    for vuln_result in data.get("results", []):
        for pkg in vuln_result.get("packages", []):
            pkg_info = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                findings.append(CveFinding(
                    package=pkg_info.get("name", ""),
                    version=pkg_info.get("version", ""),
                    cve=v.get("id", ""),
                    # ``database_specific`` may be present-but-null; coalesce so
                    # ``.get`` never runs on None. (#1918)
                    severity=(v.get("database_specific") or {}).get("severity", ""),
                    description=v.get("summary", ""),
                    source="osv-scanner",
                ))
    return findings


def _cargo_audit(repo: Path) -> list[CveFinding]:
    """Run ``cargo audit --json`` and parse CVE results."""
    result = run(
        ["cargo-audit", "audit", "--json"],
        cwd=repo,
        timeout=60,
    )
    if not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    findings: list[CveFinding] = []
    for vuln in data.get("vulnerabilities", {}).get("list", []):
        advisory = vuln.get("advisory", {})
        pkg = vuln.get("package", {})
        # ``cvss`` may be a float / None; the severity field is typed ``str``,
        # so coerce (None → ""). (#1918)
        cvss = advisory.get("cvss")
        findings.append(CveFinding(
            package=pkg.get("name", ""),
            version=pkg.get("version", ""),
            cve=advisory.get("id", ""),
            severity="" if cvss is None else str(cvss),
            description=advisory.get("title", ""),
            source="cargo-audit",
        ))
    return findings


# ── 4A.4  Upgradeability Safety Check ───────────────────────────────────


def check_upgradeability(
    repo: Path,
    *,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    graph_analysis: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[UpgradeCheck]:
    """4A.4 — Check upgradeability safety.

    For Soroban repos scans for ``update_current_contract_wasm`` and
    whether it is auth-gated.  For EVM repos uses Slither and forge.
    Integrates graph-analysis for discovering cross-contract initialization
    and upgrade paths, and explicit capability scans for two-step roles.
    """
    if skip_tools:
        return []

    # 4A.4 applies only to upgradeable targets; skip when the fingerprint
    # explicitly declares no upgrade model. An empty/unknown model still runs,
    # so graph-only callers that pass no fingerprint are unaffected. (#1099)
    if str((fingerprint or {}).get("upgradeModel") or "").lower() == "none":
        _log("upgradeModel=none, skipping 4A.4 upgrade checks")
        return []

    ga = graph_analysis or {}
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    checks: list[UpgradeCheck] = []

    if is_soroban:
        checks.append(_wasm_upgrade_check(repo))
    else:
        # A validator that never ran is NOT a pass. Previously an absent slither
        # silently omitted both EVM upgrade validators, leaving only the two
        # graph/role checks — which default to passed=True with "no unsafe …
        # found" text on empty input — so review-prep.md rendered two green rows
        # for an entirely unvalidated upgradeable target. (#2354)
        if which("slither"):
            contract = _resolve_upgrade_contract(fingerprint, scope)
            checks.append(_slither_upgrade_check(repo, contract))
        else:
            checks.append(UpgradeCheck(
                tool="slither-upgradeability",
                passed=False,
                skippedReason=tool_skip_reason("slither"),
            ))

        # The forge build check was nested inside the slither branch, so on a
        # Foundry repo without slither it never ran at all. (#2356)
        if which("forge"):
            checks.append(_forge_build_check(repo))
        else:
            checks.append(UpgradeCheck(
                tool="forge-build",
                passed=False,
                skippedReason=tool_skip_reason("forge"),
            ))

    # 2-step role check + Graph Analysis
    checks.append(_two_step_role_check(repo, ga, scope))
    checks.append(_graph_analysis_upgrade_check(ga))

    _log(f"completed {len(checks)} upgrade checks")
    return checks


def _wasm_upgrade_check(repo: Path) -> UpgradeCheck:
    """Scan Rust source for update_current_contract_wasm usage and auth."""
    upgrade_re = re.compile(r"update_current_contract_wasm")
    auth_re = re.compile(r"require_auth\s*\(")
    # Match *any* fn declaration (``pub fn``, ``pub(crate) fn``, private ``fn``),
    # so a private upgrade helper is recognised as the enclosing function rather
    # than falling through to a prior ``pub fn`` whose guard would be
    # miscredited. (#1918)
    fn_re = re.compile(r"\bfn\s+(\w+)\s*\(")

    findings: list[str] = []
    passed = True

    for rs in _rs_source_files(repo):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(rs.relative_to(repo))
        except ValueError:
            rel = rs.name

        # "\n" only — the reported ``rel:line`` must name the real line of the
        # upgrade call, and \f / \v would shift it. (#2452, #2454)
        lines = text.split("\n")
        for i, line in enumerate(lines):
            if not upgrade_re.search(line):
                continue
            # Look backward up to 60 lines for the enclosing fn (pub OR private),
            # keeping its start line so the auth window can't leak into a prior
            # function. When no enclosing fn is found, clamp to the upgrade line
            # itself rather than a fixed ``i-40`` back-scan that could pick up a
            # neighbour's require_auth. (#1918)
            fn_name = ""
            fn_start = i
            for off, bl in enumerate(reversed(lines[max(0, i - 60): i + 1])):
                fm = fn_re.search(bl)
                if fm:
                    fn_name = fm.group(1)
                    fn_start = i - off  # absolute index of the enclosing fn line
                    break
            # require_auth must appear inside the enclosing function, not in a
            # neighbour up to 40 lines above — clamp the window to fn start so a
            # prior function's guard is never miscredited. (#1100)
            window = "\n".join(lines[fn_start: i + 5])
            guarded = bool(auth_re.search(window))
            if not guarded:
                passed = False
                findings.append(
                    f"{rel}:{i + 1}: update_current_contract_wasm in "
                    f"'{fn_name}': no require_auth found in enclosing scope"
                )
            else:
                findings.append(
                    f"{rel}:{i + 1}: update_current_contract_wasm in "
                    f"'{fn_name}': require_auth present (OK)"
                )

    if not findings:
        findings.append("update_current_contract_wasm not found in source")

    return UpgradeCheck(
        tool="wasm-upgrade-scan",
        passed=passed,
        findings=findings,
    )


def _bare_contract_name(raw: str) -> str:
    """Reduce a scope/fingerprint contract entry to a bare contract name.

    Accepts ``Foo``, ``Foo.sol``, ``src/Foo.sol`` or crytic's ``src/Foo.sol:Foo``
    form and returns ``Foo`` — the identifier ``slither-check-upgradeability``
    expects as its ``ContractName`` positional. (#1087)
    """
    name = raw.strip()
    if ":" in name:                  # crytic "path:Name"
        name = name.rsplit(":", 1)[-1]
    name = name.rsplit("/", 1)[-1]   # drop any directory prefix
    if name.endswith(".sol"):
        name = name[:-len(".sol")]
    return name.strip()


def _resolve_upgrade_contract(
    fingerprint: dict | None, scope: dict | None = None,
) -> str | None:
    """Resolve a contract name for ``slither-check-upgradeability`` (doc §4A.4).

    Prefers an explicit proxy/implementation pair, then the in-scope contract
    list carried on the fingerprint/scope.  Returns ``None`` when nothing is
    resolvable, so the caller skips — rather than falsely passes — the upgrade
    validator that cannot run without a ``ContractName``. (#1087)
    """
    fp = fingerprint or {}

    # Explicit proxy/implementation pairs, if surfaced onto the fingerprint.
    for pair in fp.get("proxyImplementationPairs") or []:
        if isinstance(pair, dict):
            name = pair.get("implementation") or pair.get("proxy")
            if isinstance(name, str) and name.strip():
                return _bare_contract_name(name)

    # In-scope contract lists: Fingerprint.scope.contracts, the separate scope
    # dict, then a top-level contracts list (non-EVM fingerprints).
    for lst in (
        (fp.get("scope") or {}).get("contracts"),
        (scope or {}).get("contracts"),
        fp.get("contracts"),
    ):
        if isinstance(lst, list):
            for name in lst:
                if isinstance(name, str) and name.strip():
                    return _bare_contract_name(name)

    # scope.target single-contract descriptor.
    target = (scope or {}).get("target")
    if isinstance(target, dict):
        name = target.get("contract") or target.get("name")
        if isinstance(name, str) and name.strip():
            return _bare_contract_name(name)

    return None


# argparse/usage/crash signatures that mean a slither invocation never actually
# ran its analysis (as opposed to running and reporting findings). (#1087)
_SLITHER_EXEC_ERROR_MARKERS = (
    "the following arguments are required",  # missing positional (e.g. ContractName)
    "unrecognized arguments",
    "invalid choice",
    "error: argument",
    "traceback (most recent call last)",     # tool crash
)


def _slither_run_errored(result: subprocess.CompletedProcess) -> bool:
    """Whether a slither invocation failed to *execute* its analysis.

    An argparse/usage error, a crash, or the runner's timeout sentinel tells us
    nothing about upgrade safety, so such a run must never be scored as
    ``passed``.  Legitimate detector output (which reports findings) contains
    none of these markers. (#1087)
    """
    if result.returncode == 124:  # runner timeout sentinel
        return True
    blob = f"{result.stdout or ''}\n{result.stderr or ''}".lower()
    return any(marker in blob for marker in _SLITHER_EXEC_ERROR_MARKERS)


def _collect_slither_lines(
    stdout: str | None, findings: list[str], stderr: str | None = None,
) -> None:
    """Collect real detector lines from slither's output.

    Slither logs its detector output to **stderr** (Python ``logging``), not
    stdout, so reading only stdout dropped the findings; scan both streams. (#1918)
    """
    for stream in (stdout, stderr):
        for line in (stream or "").strip().splitlines():
            line = line.strip()
            if line and not line.startswith("INFO:") and not line.startswith("Compilation"):
                findings.append(line)


def _slither_upgrade_check(
    repo: Path, contract: str | None = None,
) -> UpgradeCheck:
    """4A.4 — Slither upgrade-pattern detectors + ``slither-check-upgradeability``.

    ``slither-check-upgradeability`` requires a ``ContractName`` positional
    (doc §4A.4); without it the tool argparse-errors and the real upgrade
    validation never runs.  We pass the resolved proxy/implementation contract,
    gate ``passed`` on a run that actually *executed* (not the exit code alone),
    and skip — rather than pass — when no contract name is resolvable. (#1087)
    """
    findings: list[str] = []

    # Slither upgrade-pattern detectors, once per Solidity project root. One
    # `slither .` from cwd=repo is a single compilation unit; the 26-root
    # explorer-export target that reported this has none, so the run exited
    # non-zero having compiled nothing and the whole 4A.4 upgrade check was
    # "inconclusive" for a reason that had nothing to do with the target's
    # upgrade model. (#3774)
    sweep = sweep_slither(
        repo,
        ["--detect",
         "uninitialized-state,incorrect-modifier,suicidal,unimplemented-functions"],
        timeout=120,
    )
    slither_errored = not sweep.produced
    if slither_errored:
        findings.append(
            "slither detector run did not execute in any project root, so the "
            "result is inconclusive"
        )
    else:
        for unit in sweep.units:
            _collect_slither_lines(unit.stdout, findings, unit.stderr)
        if sweep.coverageLimitation:
            findings.append(f"slither coverage: {sweep.coverageLimitation}")
    detect_rc = 0 if sweep.produced else 1

    # slither-check-upgradeability needs a ContractName; skip cleanly if none.
    if contract:
        result2 = run(
            ["slither-check-upgradeability", ".", contract],
            cwd=repo,
            timeout=120,
        )
        if _slither_run_errored(result2):
            findings.append(
                f"slither-check-upgradeability did not execute for '{contract}' "
                "(argparse/tool error), so upgrade validation is inconclusive"
            )
            upgrade_passed = False
        else:
            _collect_slither_lines(result2.stdout, findings, result2.stderr)
            upgrade_passed = result2.returncode == 0
    else:
        findings.append(
            "slither-check-upgradeability skipped: no proxy/implementation "
            "contract resolvable from fingerprint/scope"
        )
        upgrade_passed = False  # skipped is not passed

    # passed only when both analyses genuinely executed and were clean.
    passed = (not slither_errored) and detect_rc == 0 and upgrade_passed

    return UpgradeCheck(
        tool="slither-upgrade-patterns",
        passed=passed,
        findings=list(dict.fromkeys(findings))[:50],  # deduplicate and cap
    )


# ── 4A.5  Gas / DoS Pattern Scan ───────────────────────────────────────

_GAS_PATTERNS: list[tuple[str, str]] = [
    # Doc-specified (4A.5)
    (r"\.length\b.*\bfor\b|for\b.*\.length\b", "unbounded-loop-over-length"),
    # NB: no look-around here — ripgrep's Rust regex engine rejects it (rc 2),
    # which used to silently drop this pattern. Match any value-block call and
    # drop the gas-capped ones in _gas_pattern_hit. (#1088)
    (r"\.call\s*\{[^}]*\}", "missing-gas-cap"),
    (r"\bgasleft\s*\(\)", "gasleft-usage"),
    (r"\.push\s*\(", "uncapped-array-push"),
    # ``push-over-pull-payout`` and ``storage-array-delete`` used to live here as
    # line regexes; neither could be decided from one physical line, so both were
    # effectively dead. They now come from `_gas_context_patterns`. (#2414, #2416)
    # Additional heuristic patterns
    (r"abi\.encodePacked\s*\(", "hash-collision-risk-encodePacked"),
    (r"\btx\.origin\b", "tx-origin-usage"),
    (r"block\.timestamp", "timestamp-dependency"),
    (r"\bselfdestruct\s*\(", "selfdestruct"),
    (r"delegatecall\s*\(", "delegatecall"),
    # 8.4 Gas griefing (63/64 rule)
    (r"\.call\s*\{[^}]*gas\s*:\s*gasleft\s*\(\)\s*\*\s*63\s*/\s*64", "gas-griefing-63-64"),
    # 8.7 Storage slot griefing: mapping/array growth with user-controlled keys (heuristic)
    (r"mapping\s*\(.*=>.*\)\s*public", "public-mapping-potential-griefing"),
    (r"\[msg\.sender\]|\[tx\.origin\]|\[user\]|\[account\]", "user-indexed-storage-potential-griefing"),
]

def _gas_pattern_hit(label: str, line: str) -> bool:
    """Whether a matched line is a real hit for ``label``, or should be dropped.

    ``missing-gas-cap`` now matches any ``.call{...}`` value block (the rg engine
    can't express the "no gas:" look-around), so a call that DOES set a gas cap
    on the same line is not actually missing one — drop it. Applied on both the
    ripgrep and Python paths so they agree. (#1088)
    """
    if label == "missing-gas-cap" and re.search(r"gas\s*:", line):
        return False
    return True


# Two 4A.5 labels cannot be decided from a single physical line, and as line
# regexes both were effectively dead. ``push-over-pull-payout`` required the
# ``for`` header and the ``.transfer(`` to share a line, so an idiomatic
# multi-line payout loop was reported (if at all) only under the generic
# ``unbounded-loop-over-length`` label and the specific push-payment signal never
# reached the reviewer (#2414). ``storage-array-delete`` required a literal empty
# ``[]`` after ``delete`` — a form no valid Solidity ``delete`` statement
# produces, so ``delete users;`` and ``delete arr[i];`` both failed it and the
# detector never fired on real code (#2416). Both are derived below from the
# whole comment-stripped, literal-blanked file, and *both* ``_gas_rg`` and
# ``_gas_py`` run the pass so the two paths keep reporting one set (#2447, #2449).
_LOOP_HEADER_RE = re.compile(r"\b(?:for|while)\s*\(")
_PUSH_PAYOUT_RE = re.compile(r"\.\s*(?:transfer|send)\s*\(")

# A ``[]``-typed state variable at contract scope: ``address[] public users;``.
# Anchored to the start of a line, and ``memory``/``calldata``/``storage`` are
# deliberately absent from the qualifier list, so a local array, a storage
# pointer and a wrapped parameter all fail to match — only a genuine storage
# array can make a ``delete`` a whole-array clear. Cross-checking the identifier
# this way is what keeps the widened statement pattern from firing on the
# everyday ``delete balances[msg.sender];``. (#2416)
_ARRAY_STATE_VAR_RE = re.compile(
    r"^[ \t]*[A-Za-z_]\w*(?:\.\w+)?\s*\[\s*\]"
    r"(?:\s+(?:public|private|internal|constant|immutable))*"
    r"\s+([A-Za-z_]\w*)\s*[;=]",
    re.MULTILINE,
)
# ``delete arr;`` — a whole-array clear, O(n) in the array's length and therefore
# griefable. ``delete arr[i];`` is an element clear (O(1)) and is NOT matched.
_DELETE_ALL_RE = re.compile(r"\bdelete\s+([A-Za-z_]\w*)\s*;")


def _loop_body_span(scan: str, header_start: int) -> tuple[int, int] | None:
    """``(start, end)`` of the body of the loop whose header begins at *header_start*.

    Handles a braced body and a braceless single statement alike. Returns
    ``None`` when the header's parentheses never close, so truncated or
    malformed source degrades instead of raising. (#2414)
    """
    open_paren = scan.find("(", header_start)
    if open_paren < 0:
        return None
    depth = 0
    close = -1
    for i in range(open_paren, len(scan)):
        if scan[i] == "(":
            depth += 1
        elif scan[i] == ")":
            depth -= 1
            if depth == 0:
                close = i
                break
    if close < 0:
        return None
    j = close + 1
    while j < len(scan) and scan[j].isspace():
        j += 1
    if j < len(scan) and scan[j] == "{":
        return j, _matching_brace(scan, j)
    semi = scan.find(";", j)
    return j, (semi if semi >= 0 else len(scan))


def _gas_context_patterns(text: str, rel: str) -> list[GasPattern]:
    """The 4A.5 labels that need whole-file context. (#2414, #2416)

    *text* is expected comment-stripped; literals are blanked here too, so a
    ``.transfer(`` or a brace inside a string can neither fabricate a hit nor
    move a loop-body boundary.
    """
    scan = _blank_sol_literals(text)
    lines = text.split("\n")          # "\n" only, matching rg's ``-n`` numbering
    out: list[GasPattern] = []
    seen: set[tuple[int, str]] = set()

    def emit(pos: int, label: str) -> None:
        lineno = scan.count("\n", 0, pos) + 1
        if (lineno, label) in seen:
            return
        seen.add((lineno, label))
        out.append(GasPattern(
            file=rel,
            line=lineno,
            pattern=label,
            snippet=lines[lineno - 1].strip() if lineno <= len(lines) else "",
        ))

    for hm in _LOOP_HEADER_RE.finditer(scan):
        span = _loop_body_span(scan, hm.start())
        if span is None:
            continue
        # Anchored to the payout itself rather than the loop header: for the
        # one-line form the two coincide, so the line the pre-fix pattern
        # reported is unchanged, and a nested loop reports the payout once.
        for pm in _PUSH_PAYOUT_RE.finditer(scan, span[0], span[1]):
            emit(pm.start(), "push-over-pull-payout")

    arrays = {m.group(1) for m in _ARRAY_STATE_VAR_RE.finditer(scan)}
    if arrays:
        for dm in _DELETE_ALL_RE.finditer(scan):
            if dm.group(1) in arrays:
                emit(dm.start(), "storage-array-delete")
    return out


def _gas_context_files(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[GasPattern]:
    """``_gas_context_patterns`` over the same ``.sol`` set both 4A.5 paths use."""
    out: list[GasPattern] = []
    for sol in _sol_files(repo, dirs, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name
        out.extend(_gas_context_patterns(_strip_sol_comments(text), rel))
    return out


# Soroban/Rust DoS and panic patterns
_RS_GAS_PATTERNS: list[tuple[str, str]] = [
    (r"\.unwrap\s*\(\)", "unwrap-panic"),
    (r"\.expect\s*\(", "expect-panic"),
    (r"\bpanic!\s*\(", "explicit-panic"),
    (r"\bunwrap_or_else\s*\(\s*\|\s*_\s*\|\s*panic!", "unwrap-or-else-panic"),
    (r"\boverflow\b|checked_add|checked_mul|checked_sub|checked_div", "arithmetic-overflow-check"),
    (r"for\b.*in\b.*\.iter\(\)", "loop-over-collection"),
    (r"\.persistent\(\)\.set\s*\(", "persistent-storage-write"),
    (r"env\.ledger\(\)\.timestamp\s*\(\)", "ledger-timestamp-dependency"),
    (r"update_current_contract_wasm\s*\(", "wasm-upgrade"),
]


def scan_gas_patterns(
    repo: Path,
    *,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> list[GasPattern]:
    """4A.5 — Scan for gas / DoS anti-patterns.

    For Soroban repos scans ``.rs`` files for panic/unwrap/overflow/TTL
    patterns.  For EVM repos uses ripgrep or Python regex on ``.sol``.
    """
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    if is_soroban:
        patterns = _gas_rs(repo)
        _log(f"found {len(patterns)} DoS/panic patterns (Soroban)")
        return patterns

    dirs = _sol_dirs(repo)
    if not skip_tools and which("rg"):
        patterns = _gas_rg(repo, dirs, scope)
    else:
        patterns = _gas_py(repo, dirs, scope)

    if not patterns:
        _log_if_no_sol_sources(repo, dirs, "gas/DoS pattern scan", scope)
    _log(f"found {len(patterns)} gas/DoS patterns")
    return patterns


def _gas_rs(repo: Path) -> list[GasPattern]:
    """Pure-Python Rust/Soroban DoS pattern scanner."""
    results: list[GasPattern] = []
    compiled = [(re.compile(p), lbl) for p, lbl in _RS_GAS_PATTERNS]

    for rs in _rs_source_files(repo):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(rs.relative_to(repo))
        except ValueError:
            rel = rs.name

        # "\n" only, matching the real file's numbering. (#2452, #2454)
        for i, line in enumerate(text.split("\n"), 1):
            for regex, label in compiled:
                if regex.search(line):
                    results.append(GasPattern(
                        file=rel,
                        line=i,
                        pattern=label,
                        snippet=line.strip(),
                    ))
    return results


def _gas_rg(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[GasPattern]:
    results: list[GasPattern] = []
    stripped: dict[Path, list[str] | None] = {}
    for pattern, label in _GAS_PATTERNS:
        dir_args = [str(d) for d in dirs]
        if not dir_args:
            continue
        result = run(
            ["rg", "--no-heading", "-n"] + _rg_sol_globs() + ["-e", pattern]
            + dir_args,
            cwd=repo,
            timeout=30,
        )
        if _rg_failed(result.returncode, pattern):
            continue
        if result.returncode == 1 or not result.stdout:
            continue
        compiled = re.compile(pattern)
        for line in result.stdout.strip().splitlines():
            m = re.match(r"^(.+?):(\d+):(.*)$", line)
            if not m:
                continue
            snippet = m.group(3).strip()
            fpath = m.group(1)
            try:
                fpath = str(Path(fpath).relative_to(repo))
            except ValueError:
                pass
            # Same test/mock/vendor exclusion the Python walker applies. (#2443)
            if _is_excluded_sol(repo / fpath, repo, scope):
                continue
            # Drop hits that live only inside a comment (keep parity with the
            # comment-stripped Python path) (#1918). The single-line strip only
            # knew ``//``, so a ``selfdestruct(``/``delegatecall(`` inside a
            # ``/* … */`` block was reported as a live site here while
            # ``_gas_py`` dropped it — re-check the file's comment-blanked line
            # instead, degrading to the old check if it can't be read.
            # (#2395, #2397)
            probe = _stripped_source_line(repo / fpath, int(m.group(2)), stripped)
            if probe is None:
                probe = _strip_line_comment(snippet)
            if not compiled.search(probe):
                continue
            # Judge the gas-cap exclusion on the same comment-blanked text the
            # Python path uses, so both agree on a commented-out ``gas:``.
            if not _gas_pattern_hit(label, probe):
                continue
            results.append(GasPattern(
                file=fpath,
                line=int(m.group(2)),
                pattern=label,
                snippet=snippet,
            ))
    # The two whole-file labels can't be expressed as rg line patterns; run the
    # same pass the Python path runs so both keep reporting one set. (#2414, #2416)
    results.extend(_gas_context_files(repo, dirs, scope))
    # rg's parallel walk emits in thread-completion order, so ``gasPatterns`` was
    # ordered differently on every run and differently again from the Python
    # fallback. Sort so the artifact is reproducible. (#2447, #2449)
    results.sort(key=lambda g: (g.file, g.line, g.pattern))
    return results


def _gas_py(
    repo: Path, dirs: list[Path], scope: dict | None = None,
) -> list[GasPattern]:
    results: list[GasPattern] = _gas_context_files(repo, dirs, scope)
    compiled = [(re.compile(p), lbl) for p, lbl in _GAS_PATTERNS]
    for sol in _sol_files(repo, dirs, scope):
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(sol.relative_to(repo))
        except ValueError:
            rel = sol.name
        # Blank comments so a commented ``selfdestruct(``/``delegatecall(``
        # is not reported as a real site (line numbers preserved). (#1918)
        text = _strip_sol_comments(text)
        # "\n" only, matching rg's ``-n`` numbering. (#2452, #2454)
        for i, raw_line in enumerate(text.split("\n"), 1):
            for regex, label in compiled:
                if regex.search(raw_line) and _gas_pattern_hit(label, raw_line):
                    results.append(GasPattern(
                        file=rel,
                        line=i,
                        pattern=label,
                        snippet=raw_line.strip(),
                    ))
    # Same key the rg path sorts on, so the two paths agree exactly. (#2447, #2449)
    results.sort(key=lambda g: (g.file, g.line, g.pattern))
    return results


# ── orchestrator ────────────────────────────────────────────────────────


_SRC_EXT_RE = re.compile(r"\.(sol|rs|vy|cairo|move|fe|huff)$", re.IGNORECASE)


def _plan_stem(ref: str) -> str:
    """Reduce a locator / entry point to a comparable file stem.

    Mirrors the Phase 3 ``_entry_point_stem`` (#1043): ``src/Vault.sol`` →
    ``vault``, ``Vault.withdraw`` → ``vault``, ``withdraw`` → ``withdraw``. Lets a
    function-keyed review lead line up with a file-keyed ``reviewOrder`` locator.
    """
    base = ref.replace("\\", "/").split("/")[-1]
    stripped = _SRC_EXT_RE.sub("", base)
    if stripped == base and "." in stripped:
        stripped = stripped.split(".", 1)[0]  # Contract.func → Contract
    return stripped.lower()


def _fork_rank_index(fork_delta: dict | None) -> dict[str, int]:
    """Map each fork-changed file stem → its rank in ``fork-delta.reviewOrder``.

    ``reviewOrder`` is a priority-ranked list of ``file:start-end`` locators
    (highest-risk fork change first). The stem index lets a review lead be
    matched to the earliest fork change that touches its file.
    """
    order = (fork_delta or {}).get("reviewOrder") or []
    ranks: dict[str, int] = {}
    for i, loc in enumerate(order):
        if not isinstance(loc, str):
            continue
        file = loc.rsplit(":", 1)[0].strip()  # drop the ``:start-end`` suffix
        stem = _plan_stem(file)
        if stem and stem not in ranks:
            ranks[stem] = i  # keep the earliest (highest-risk) rank
    return ranks


def _review_queue_order(threat_model: dict | None) -> dict[str, int]:
    """Map each ``reviewQueue`` entry point → its position in the queue.

    ``reviewQueue`` (threat-model.json) is pre-sorted by priority, so a smaller
    index means the framework wants that entry point reviewed sooner.
    """
    queue = (threat_model or {}).get("reviewQueue") or []
    order: dict[str, int] = {}
    for entry in queue:
        if not isinstance(entry, dict):
            continue
        ep = entry.get("entryPoint", "")
        if ep and ep not in order:
            order[ep] = len(order)
    return order


def _lead_fork_rank(lead: dict, fork_ranks: dict[str, int]) -> int | None:
    """Earliest ``reviewOrder`` rank of a fork change touching this lead, else None."""
    if not fork_ranks:
        return None
    refs = [lead.get("entryPoint", ""), *(lead.get("callChain") or [])]
    ranks = [fork_ranks[s] for s in (_plan_stem(r) for r in refs if r) if s in fork_ranks]
    return min(ranks) if ranks else None


def _sequence_review_leads(
    leads: list[dict],
    fork_delta: dict | None,
    threat_model: dict | None,
) -> list[dict]:
    """Sequence the review work queue by fork-delta / reviewQueue signals.

    Ordering (stable — ties keep the incoming Phase-3 ``finalPriority`` order):
      1. leads touching a fork-changed file first, ranked by ``reviewOrder``;
      2. then by the entry point's position in threat-model ``reviewQueue``;
      3. otherwise unchanged.

    Every lead is annotated with ``forkChanged``. With neither signal present the
    leads are returned in their original order (all ``forkChanged=False``), so
    the phase degrades to the prior stable default.
    """
    fork_ranks = _fork_rank_index(fork_delta)
    rq_order = _review_queue_order(threat_model)
    rq_default = len(rq_order)  # entry points absent from the queue sort last

    decorated: list[tuple[int, int, int, int, dict]] = []
    for idx, lead in enumerate(leads):
        fork_rank = _lead_fork_rank(lead, fork_ranks)
        lead["forkChanged"] = fork_rank is not None
        fork_bucket = 0 if fork_rank is not None else 1
        rq_rank = rq_order.get(lead.get("entryPoint", ""), rq_default)
        decorated.append((fork_bucket, fork_rank or 0, rq_rank, idx, lead))

    decorated.sort(key=lambda t: t[:4])
    return [t[4] for t in decorated]


def _extract_synthesis_leads(
    phase3_synthesis: dict,
    top_n: int = 50,
    *,
    fork_delta: dict | None = None,
    threat_model: dict | None = None,
) -> list[dict]:
    """Return the top-*top_n* entries from the synthesis review priority queue.

    Each entry preserves the synthesis fields (entryPoint, accessControl,
    finalPriority, boostReasons) so the Phase 4 reviewer has an ordered
    work queue ready to use.

    The queue is then *sequenced* by two auditor-relevant signals the framework
    already computes but that Phase 4 planning previously ignored:
    ``fork-delta.json`` ``reviewOrder`` (fork-changed code first) and
    ``threat-model.json`` ``reviewQueue`` (recommended review order). Absent
    both, the Phase-3 ``finalPriority`` order is preserved. (#1287)
    """
    # Coerce to a list and skip non-dict entries — the queue is external input
    # and may be malformed; the sibling ``_review_queue_order`` already guards
    # the same way. (#1918)
    raw_queue = (phase3_synthesis or {}).get("reviewPriorityQueue", [])
    queue: list[dict] = raw_queue if isinstance(raw_queue, list) else []
    # Already sorted descending by finalPriority from Phase 3 synthesis
    leads: list[dict] = []
    seen_eps: set[str] = set()
    for entry in queue:
        if not isinstance(entry, dict):
            continue
        ep = entry.get("entryPoint", "")
        if ep and ep not in seen_eps:
            seen_eps.add(ep)
            leads.append({
                "entryPoint": ep,
                "accessControl": entry.get("accessControl", ""),
                "callChain": entry.get("callChain", []),
                "finalPriority": entry.get("finalPriority", 0),
                "boostReasons": entry.get("boostReasons", []),
            })
        if len(leads) >= top_n:
            break
    return _sequence_review_leads(leads, fork_delta, threat_model)



def leads_from_static_analysis(
    static_analysis: dict | None, top_n: int = 50,
) -> list[dict]:
    """A work queue rebuilt from the triaged findings, when the synthesis
    artefact is missing but the analysis one is present. (#3524)

    `phase3-synthesis.json` is the ranking step, not the data: on one target it
    had not run, but `static-analysis.json` held 25 triaged true positives
    including the audit's Critical. Falling back to them recovers a
    target-specific queue instead of leaving the p4C proposals path with the
    generic 12-objective checklist -- which is the honest-but-useless outcome.

    Ordered by severity, then by how many detectors agree on the locus. A
    finding two detectors independently reached is a better lead than one only
    a single pattern matched.
    """
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    by_locus: dict[str, dict] = {}
    # `analyzer_run`, not `run`: this module imports a `run` helper, and the
    # loop variable would shadow it (F823, the same trap as #3476).
    for analyzer_run in (static_analysis or {}).get("runs") or []:
        if not isinstance(analyzer_run, dict):
            continue
        for finding in analyzer_run.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            locus = f"{finding.get('file', '')}:{finding.get('line', 0)}"
            if locus == ":0":
                continue
            severity = str(finding.get("severity") or "").strip().lower()
            entry = by_locus.setdefault(locus, {
                "entryPoint": locus,
                "accessControl": "",
                "callChain": [],
                "finalPriority": 0,
                "boostReasons": [],
                "detectors": [],
            })
            detector = str(finding.get("detector") or "")
            if detector and detector not in entry["detectors"]:
                entry["detectors"].append(detector)
            entry["severity"] = min(
                entry.get("severity", "informational"), severity,
                key=lambda s: rank.get(s, 5),
            )
    for entry in by_locus.values():
        agreeing = len(entry["detectors"])
        entry["finalPriority"] = (
            (5 - rank.get(entry.get("severity", ""), 5)) * 10 + agreeing
        )
        entry["boostReasons"] = [
            f"rebuilt from static-analysis.json ({agreeing} detector(s) agree): "
            f"phase3-synthesis.json was absent"
        ]
    ordered = sorted(
        by_locus.values(),
        key=lambda e: (-e["finalPriority"], e["entryPoint"]),
    )
    return ordered[:top_n]



def _review_prep_limitation(
    phase3_synthesis: dict | None, leads: list, rebuilt: bool,
) -> str:
    """Say when the work queue is not this target's. (#3524)

    A phase whose primary input is missing must say so, not quietly substitute a
    generic one. `synthesisLeads: 0` was the only trace, and it reads as "p3
    found no leads worth carrying forward".
    """
    if phase3_synthesis and leads:
        return ""
    if rebuilt:
        return (
            f"p3_automated_triage/phase3-synthesis.json was absent, so the "
            f"work queue below was REBUILT from static-analysis.json's triaged "
            f"findings ({len(leads)} lead(s)). It is target-specific but "
            f"unranked by the phase-3 synthesis signals (entry points, access "
            f"control, call chains). Run `triage-output` and re-run review_prep "
            f"for the full ranking"
        )
    if not phase3_synthesis:
        return (
            "p3_automated_triage/phase3-synthesis.json was absent and "
            "static-analysis.json supplied no usable finding, so the p4C "
            "finding-proposals path falls back to the GENERIC 12-objective "
            "checklist. That queue contains nothing about this target. Run "
            "`triage-output` first. UNKNOWN about what needs reviewing, not a "
            "target with no leads"
        )
    return (
        "phase3-synthesis.json was read but yielded no lead, so the p4C "
        "work queue is the generic 12-objective checklist rather than this "
        "target's. See notes for which half of the wiring is missing"
    )


def _synthesis_lead_note(phase3_synthesis: dict | None, leads: list) -> str:
    """Why ``synthesisLeads`` is empty, when it is. Pure. (#3421)"""
    if leads:
        return ""
    if not phase3_synthesis:
        return (
            # `triage-synthesis` never existed as a subcommand or a tool, so an
            # operator following this instruction had nothing to run -- and
            # nothing else produced the artifact either, which is why the
            # message fired on every run. `triage-output` writes it now. (#3482)
            "synthesisLeads is empty because p3_automated_triage/"
            "phase3-synthesis.json was not read: run `triage-output` first. "
            "The p4C finding-proposals path takes its whole work-queue from "
            "this field, so it has nothing to do. This is UNKNOWN about what "
            "needs reviewing, not a target with no leads"
        )
    raw = phase3_synthesis.get("reviewPriorityQueue")
    if not isinstance(raw, list) or not raw:
        return (
            "synthesisLeads is empty because phase3-synthesis.json carries no "
            "reviewPriorityQueue. Phase 3 ran but ranked no locus, so p4C has "
            "no work-queue; re-check the triage output before reading this as "
            "a clean surface"
        )
    return (
        f"synthesisLeads is empty although the phase-3 queue holds {len(raw)} "
        f"entry/entries: none carries an `entryPoint`, which is the key the "
        f"bridge joins on. That is a wiring break, not a target with no leads"
    )


def run_automated_review_prep(
    repo: Path,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    graph_analysis: dict | None = None,
    phase3_synthesis: dict | None = None,
    #: The triaged findings, used to rebuild the work queue when the synthesis
    #: artefact is absent. (#3524)
    static_analysis: dict | None = None,
    fork_delta: dict | None = None,
    threat_model: dict | None = None,
    environment: dict | None = None,
    scope: dict | None = None,
) -> ReviewPrep:
    """Phase 4A — Automated Review Prep → ReviewPrep.

    Runs five automated scans before the manual review phase:
      4A.1 — Transfer Site Mapping
      4A.2 — Auth Surface Extraction
      4A.3 — Dependency CVE Scan
      4A.4 — Upgradeability Safety Check
      4A.5 — Gas / DoS Pattern Scan
      4A.6 — Phase 3 Synthesis Bridge (priority queue entries, sequenced by
             fork-delta ``reviewOrder`` and threat-model ``reviewQueue``)

    Pass ``fingerprint={"framework": "soroban"}`` to activate Rust/Soroban
    code paths.  All other fingerprint values use the EVM/Solidity paths.
    When ``phase3_synthesis`` is provided the top-50 entries from the
    synthesis ``reviewPriorityQueue`` are attached as ``synthesisLeads``,
    sequenced fork-changed-first via ``fork_delta`` (``reviewOrder``) and the
    ``threat_model`` ``reviewQueue`` (both optional; absent → Phase-3 order).
    """
    _log("starting automated review prep")

    prep = ReviewPrep()

    # 4A.1
    prep.transferSites = scan_transfer_sites(
        repo, skip_tools=skip_tools, fingerprint=fingerprint,
        environment=environment, scope=scope,
    )
    if prep.transferSites and output_dir:
        save_raw(output_dir, "transfer-sites", json.dumps(
            [s.__dict__ for s in prep.transferSites], indent=2,
        ))

    # 4A.2
    prep.authSurface = extract_auth_surface(
        repo, skip_tools=skip_tools, fingerprint=fingerprint,
        environment=environment, scope=scope,
    )
    # Any identifier in the signature tail counts as a guard, so a
    # `whenNotPaused`-only function read as access-controlled (#2456, #2457).
    # With the typed model on, each function gets a guard-kind Choice and the
    # shared row-1.8 reach Noul beside its modifiers. (#3861)
    jev_review.classify_guards(repo, prep.authSurface, output_dir=output_dir)
    if prep.authSurface and output_dir:
        # `strip_empty_jev`: the raw dump goes through `__dict__`, not
        # `to_dict`, so the empty `jev` field would otherwise reach the file.
        save_raw(output_dir, "auth-surface", json.dumps(
            [strip_empty_jev(a.__dict__) for a in prep.authSurface], indent=2,
        ))

    # 4A.3
    prep.cveScan = scan_dependency_cves(repo, skip_tools=skip_tools)
    # A scanner that never ran must not read as a clean dependency tree, so the
    # skip travels in ``notes`` and the empty ``cveScan`` stays reconcilable as
    # "skipped" rather than "clean". (#2410)
    cve_skips = dependency_cve_skips(repo, skip_tools=skip_tools)
    if cve_skips:
        _log("4A.3 scanners that did not run: " + "; ".join(cve_skips))
        prep.notes = "\n".join(
            n for n in (prep.notes, _cve_scan_note(cve_skips)) if n
        )

    # 4A.4
    prep.upgradeChecks = check_upgradeability(
        repo, skip_tools=skip_tools, fingerprint=fingerprint,
        graph_analysis=graph_analysis, environment=environment, scope=scope,
    )

    # 4A.5
    prep.gasPatterns = scan_gas_patterns(
        repo, skip_tools=skip_tools, fingerprint=fingerprint,
        environment=environment, scope=scope,
    )

    # 4A.6 — Phase 3 synthesis bridge, sequenced by fork-delta / reviewQueue (#1287)
    #
    # `prepare_finding_proposals` takes its whole work-queue from
    # `synthesisLeads`, so an empty one silences the p4C prepare/apply path
    # entirely. It came back 0 on a target whose p3 handed p4 a ranked 19-locus
    # queue and whose p4 went on to produce 76 findings across 7 lanes — with
    # `notes: ""` and no `coverageLimitation`, so there was no way to tell
    # "nothing qualified as a lead" from "the upstream wiring did not connect".
    # Say which it is. (#3421)
    if phase3_synthesis:
        prep.synthesisLeads = _extract_synthesis_leads(
            phase3_synthesis, fork_delta=fork_delta, threat_model=threat_model,
        )
        fork_n = sum(1 for x in prep.synthesisLeads if x.get("forkChanged"))
        _log(
            f"attached {len(prep.synthesisLeads)} synthesis leads from priority "
            f"queue ({fork_n} touching fork-changed code)"
        )
    # The synthesis artefact is the RANKING step, not the data. When it is
    # absent but static-analysis.json is present, rebuild the queue from the
    # triaged findings rather than leaving p4C with the generic 12-objective
    # checklist: on one target that recovered 25 true positives including the
    # audit's Critical, all of which existed and only the ranking step had not
    # run. A silent generic substitution is the failure this fixes -- nothing in
    # the artefact said the specific queue had been replaced. (#3524)
    rebuilt = False
    if not prep.synthesisLeads and static_analysis:
        prep.synthesisLeads = _sequence_review_leads(
            leads_from_static_analysis(static_analysis), fork_delta, threat_model,
        )
        rebuilt = bool(prep.synthesisLeads)
        if rebuilt:
            _log(
                f"4A.6 phase3-synthesis.json absent; rebuilt "
                f"{len(prep.synthesisLeads)} lead(s) from static-analysis.json"
            )
    # The queue order is the fork / reviewQueue sequencing over p3's order, or
    # a severity-then-locus sort when rebuilt, so a reviewer opened leads in
    # file-name order within a bucket (#3524). With the typed model on, one
    # Score per lead re-sorts the scored leads among the slots they hold;
    # each keeps its incoming position as `heuristicValue`. (#3864)
    prep.synthesisLeads = jev_review.order_leads(
        repo, prep.synthesisLeads, output_dir=output_dir)
    lead_note = _synthesis_lead_note(phase3_synthesis, prep.synthesisLeads)
    if lead_note:
        _log("4A.6 " + lead_note)
        prep.notes = "\n".join(n for n in (prep.notes, lead_note) if n)
    prep.coverageLimitation = _review_prep_limitation(
        phase3_synthesis, prep.synthesisLeads, rebuilt)
    if prep.coverageLimitation:
        _log("4A.6 " + prep.coverageLimitation)

    # 4A.7 — p2→p4 review-lane routing. The Datalog router was dead code: no
    # CLI, MCP or phase module called it, so no audit ever recorded a
    # `LaneDecision`, the rules were never evaluated on real pipeline data, and
    # the lane fan-out stayed procedural prose in the agent file — the auditable
    # why-provenance the module exists to provide was never realised. This is
    # the artifact-facing half: each selected lane travels in review-prep.json
    # next to the signals that selected it. (#2415)
    block = lane_routing_block(fingerprint, threat_model, output_dir=output_dir)
    prep.laneRouting = LaneRouting(
        signals=[str(s) for s in block.get("signals", [])],
        lanes=[
            LaneDecisionEntry(
                lane=str(e.get("lane", "")),
                because=[str(b) for b in e.get("because", [])],
            )
            for e in block.get("lanes", [])
        ],
        skippedReason=str(block.get("skippedReason", "")),
        jev=dict(block.get("jev") or {}),
    )
    if prep.laneRouting.skippedReason:
        _log("4A.7 review-lane routing did not run: " + prep.laneRouting.skippedReason)
    else:
        lanes = [le.lane for le in prep.laneRouting.lanes]
        _log(f"4A.7 routed {len(lanes)} review lane(s): {', '.join(lanes) or '(none)'}")

    _log("done")
    return prep

def _forge_build_check(repo: Path) -> UpgradeCheck:
    """Verify the target compiles, so storage layouts are extractable at all.

    This was named ``forge-storage-layout`` and its docstring claimed to "run
    ``forge inspect <Contract> storage-layout`` to check storage collisions" —
    but it only ever ran ``forge build`` and reported ``passed=True`` on any
    successful compile, so a genuine storage collision between proxy
    implementations was recorded as a *passed layout check*. It is renamed to
    what it actually does. A real collision check needs a baseline to diff
    against, which p4 does not have; that comparison lives in p9's
    ``storage_layout_diff`` (``storage-layout-viz``), against the audited
    implementation. (#2356, #2358)
    """
    result = run(["forge", "build"], cwd=repo, timeout=120)
    if result.returncode != 0:
        return UpgradeCheck(
            tool="forge-build",
            passed=False,
            findings=[
                "forge build failed. Storage layouts are not extractable, so "
                "no layout check is possible on this target.",
            ],
        )
    return UpgradeCheck(
        tool="forge-build",
        passed=True,
        findings=[
            "forge build succeeded. Storage layouts are extractable. NOTE: "
            "this is a compile check, not a storage-collision check; diff the "
            "layout against the deployed implementation with p9 "
            "storage-layout-viz.",
        ],
    )

# A privileged-role *transfer* method: the transfer verb and the
# owner/admin/role noun must be *adjacent* (part of one identifier —
# ``transferOwnership``, ``transferAdmin``, ``setPendingOwner``), not merely both
# present somewhere in the entry. The old loose ``"transfer" in name and "owner"
# in name`` mis-fired on a token-moving ``batchTransfer`` sitting on any
# ``onlyOwner`` node. (#1918)
_ROLE_TRANSFER_RE = re.compile(
    r"transfer(?:owner|admin|role)"
    r"|pending(?:owner|admin|role)"
    r"|(?:owner|admin|role)transfer",
    re.IGNORECASE,
)
# An accept/claim step may carry a ``pending`` qualifier between the verb and
# the noun (``acceptPendingOwner``/``acceptPendingAdmin``); ``pending`` is
# optional so both the plain and pending-qualified names count as an accept
# mechanism. Without this the pending-qualified accept was classified as a
# transfer (via ``_ROLE_TRANSFER_RE``'s pending branch) but not as an accept,
# yielding a false-positive "two-step transfer without accept". (#1918)
_ROLE_ACCEPT_RE = re.compile(
    r"accept(?:pending)?(?:owner|admin|role|ership|defaultadmin)"
    r"|claim(?:pending)?(?:owner|admin|role|ership)",
    re.IGNORECASE,
)


def _two_step_role_source_fallback(
    repo: Path, scope: dict | None = None,
) -> UpgradeCheck:
    """Two-step role verdict from the Solidity sources, when the graph is absent.

    ``_two_step_role_check`` derived its verdict solely from graph-analysis, so
    with ``graph-analysis.json`` missing or empty (4A run before graph analysis,
    or a target the graph pass doesn't cover) it returned ``passed=True`` with
    "No explicit role transfer mechanism identified" — an inconclusive check
    rendered as a cleared one — while the ``repo`` it was handed went unused. Read
    the sources instead, and when there are none to read say so via
    ``skippedReason`` rather than passing. (#2418)
    """
    files = _sol_files(repo, _sol_dirs(repo), scope)
    if not files:
        return UpgradeCheck(
            tool="two-step-role-scan",
            passed=False,
            skippedReason=(
                "graph-analysis.json unavailable and no Solidity sources found, so "
                "the two-step role check was not performed"
            ),
        )

    has_transfer = False
    has_accept = False
    for sol in files:
        try:
            text = _strip_sol_comments(sol.read_text(errors="replace"))
        except OSError:
            continue
        for m in re.finditer(r"function\s+(\w+)\s*\(", text):
            name = m.group(1)
            if _ROLE_TRANSFER_RE.search(name):
                has_transfer = True
            if _ROLE_ACCEPT_RE.search(name):
                has_accept = True

    if has_transfer and not has_accept:
        return UpgradeCheck(
            tool="two-step-role-scan",
            passed=False,
            findings=[
                "Role migration (transferOwnership/transferAdmin) declared "
                "without a two-step accept mechanism. Susceptible to fat-finger "
                "errors. (Source scan, graph analysis unavailable; an accept "
                "step inherited from an out-of-scope base would not be seen.)"
            ],
        )
    if has_transfer:
        return UpgradeCheck(
            tool="two-step-role-scan",
            passed=True,
            findings=[
                "Found two-step role migration pattern (transfer + accept/claim) "
                "in sources - OK. (Source scan, graph analysis unavailable.)"
            ],
        )
    return UpgradeCheck(
        tool="two-step-role-scan",
        passed=True,
        findings=[
            "No role transfer mechanism declared in the scanned sources, so "
            "there is no migration step to two-step. (Source scan, graph "
            "analysis unavailable.)"
        ],
    )


def _two_step_role_check(
    repo: Path, ga: dict, scope: dict | None = None,
) -> UpgradeCheck:
    """Explicit capability scan for two-step roles to prevent admin key migration fat-finger errors."""
    findings = []
    passed = True

    # authGraph is nested under traitAnalysis as AuthTraitGraph{entries,
    # unprotectedStructs}; each entry is {node, authTraits, inherited, note}.
    # Every hop is isinstance-guarded: a present-but-wrongly-typed
    # ``traitAnalysis``/``authGraph`` (``{"authGraph": "oops"}``) raised
    # AttributeError out of 4A.4 instead of degrading. (#2418)
    trait = ga.get("traitAnalysis")
    auth_graph = trait.get("authGraph") if isinstance(trait, dict) else None
    entries = (
        auth_graph.get("entries") or [] if isinstance(auth_graph, dict) else []
    )
    if not isinstance(entries, list):
        entries = []

    # No graph facts to reason over — fall back to the sources rather than
    # reporting an unperformed check as a pass. (#2418)
    if not entries:
        return _two_step_role_source_fallback(repo, scope)

    has_transfer = False
    has_accept = False

    # Semantic check from Graph Analysis Auth Traits. Match the specific
    # role-migration method names (adjacent verb+noun) rather than loose
    # co-occurring substrings, so a plain token ``transfer`` no longer looks like
    # an ownership transfer. (#1918)
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        node = (entry.get("node") or "").lower()
        traits_text = " ".join(
            str(t) for t in (entry.get("authTraits") or [])
        ).lower()
        name = f"{node} {traits_text}"
        if _ROLE_TRANSFER_RE.search(name):
            has_transfer = True
        if _ROLE_ACCEPT_RE.search(name):
            has_accept = True

    if has_transfer and not has_accept:
        passed = False
        findings.append("Role migration (transferOwnership/transferAdmin) found without a two-step accept mechanism. Susceptible to fat-finger errors.")
    elif has_transfer and has_accept:
        findings.append("Found two-step role migration pattern (transfer + accept/claim) - OK.")
    else:
        findings.append("No explicit role transfer mechanism identified in graph analysis traits.")

    return UpgradeCheck(
        tool="two-step-role-scan",
        passed=passed,
        findings=findings
    )

def _graph_analysis_upgrade_check(ga: dict) -> UpgradeCheck:
    """Integrate graph-analysis.json facts to discover cross-contract initialization and delegatecall sinks."""
    findings = []
    passed = True

    # ``.get(k, {})`` only covers an ABSENT key: a present-but-null ``callGraph``
    # (or a non-dict / non-list one, or a string element in ``externalCalls``)
    # raised AttributeError out of 4A.4 rather than degrading. (#2418)
    call_graph = ga.get("callGraph")
    if not isinstance(call_graph, dict):
        call_graph = {}
    external_calls = call_graph.get("externalCalls")
    if not isinstance(external_calls, list):
        external_calls = []

    # Delegatecall boundaries live on externalCalls (GraphExternalCall carries
    # callType/fromFunction/toFunction); CallGraphSink is only {function,
    # contract} and has no call type, so it can't flag delegatecalls.
    for call in external_calls:
        if not isinstance(call, dict):
            continue
        if (call.get("callType") or "").lower() == "delegatecall":
            passed = False
            findings.append(
                "External delegatecall boundary: "
                f"{call.get('fromFunction', '')} -> {call.get('toFunction', '')}"
            )

    if not findings:
        findings.append("No unsafe graph analysis upgrade boundaries or delegatecall sinks found.")

    return UpgradeCheck(
        tool="graph-analysis-upgrade",
        passed=passed,
        findings=findings
    )
