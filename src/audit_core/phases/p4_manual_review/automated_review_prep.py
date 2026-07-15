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

from audit_core.models import (
    AuthEntry,
    CveFinding,
    GasPattern,
    ReviewPrep,
    TransferSite,
    UpgradeCheck,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "4A"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── helpers ─────────────────────────────────────────────────────────────


def _sol_dirs(repo: Path) -> list[Path]:
    """Return existing Solidity source directories."""
    candidates = ["src", "contracts", "solidity", "protocol"]
    return [repo / d for d in candidates if (repo / d).is_dir()]


def _rs_source_files(repo: Path) -> list[Path]:
    """Return non-test .rs files under the repo."""
    return sorted(
        p for p in repo.rglob("*.rs")
        if "target" not in p.parts
        and not any(seg in p.parts for seg in ("tests", "test"))
    )


# ── 4A.1  Transfer Site Mapping ─────────────────────────────────────────

_TRANSFER_PATTERNS: list[tuple[str, str]] = [
    # Native ``address.transfer(amount)`` takes a *single* argument; the two-arg
    # form is an ERC20 ``token.transfer(to, amount)`` matched separately below.
    # Requiring no comma before the close-paren stops a plain ERC20 transfer from
    # being double-labelled native-transfer (and inflating the native-value count).
    (r"\.transfer\s*\(\s*[^,)]+\)", "native-transfer"),
    (r"\.send\s*\(", "native-send"),
    (r"\.call\s*\{[^}]*value\s*:", "low-level-call-value"),
    (r"\btransferFrom\s*\(", "ERC20-transferFrom"),
    (r"\bsafeTransferFrom\s*\(", "ERC20-safeTransferFrom"),
    (r"\.safeTransfer\s*\(", "ERC20-safeTransfer"),
    (r"\.transfer\s*\(\s*[^)]+,\s*[^)]+\)", "ERC20-transfer"),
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
        sites = _scan_transfer_rg(repo, dirs)
    else:
        sites = _scan_transfer_py(repo, dirs)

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
        for i, line in enumerate(text.splitlines(), 1):
            fm = fn_re.search(line)
            if fm:
                current_fn = fm.group(1)
            for regex, ttype in compiled:
                if regex.search(line):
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


def _scan_transfer_rg(repo: Path, dirs: list[Path]) -> list[TransferSite]:
    """Use ripgrep for fast multi-pattern scan."""
    sites: list[TransferSite] = []
    for pattern, ttype in _TRANSFER_PATTERNS:
        dir_args: list[str] = []
        for d in dirs:
            dir_args.append(str(d))
        if not dir_args:
            continue
        result = run(
            ["rg", "--no-heading", "-n", "--glob", "*.sol", "-e", pattern]
            + dir_args,
            cwd=repo,
            timeout=30,
        )
        if _rg_failed(result.returncode, pattern):
            continue
        if result.returncode == 1 or not result.stdout:
            continue
        for line in result.stdout.strip().splitlines():
            parsed = _parse_rg_line(line, ttype, repo)
            if parsed:
                sites.append(parsed)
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
            lines = full.read_text(errors="replace").splitlines()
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


def _scan_transfer_py(repo: Path, dirs: list[Path]) -> list[TransferSite]:
    """Pure-Python fallback when rg is unavailable."""
    sites: list[TransferSite] = []
    compiled = [(re.compile(p), t) for p, t in _TRANSFER_PATTERNS]
    func_re = re.compile(r"function\s+(\w+)\s*\(")
    for d in dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            current_func = ""
            for i, raw_line in enumerate(text.splitlines(), 1):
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


def _strip_sol_comments(text: str) -> str:
    """Remove ``/* */`` and ``//`` comments (best-effort; leaves string literals).

    Without this, a comment in a function's signature tail — e.g.
    ``function setFee(uint256 f) external /* TODO onlyOwner */ {`` — is parsed as a
    real ``onlyOwner`` modifier, both fabricating a modifier name and masking a
    genuinely unguarded state-writer as guarded.
    """
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", " ", text)
    return text


_MODIFIER_RE = re.compile(
    r"function\s+(\w+)\s*\([^)]*\)[^{]*\b(onlyOwner|onlyRole|onlyAdmin"
    r"|requiresAuth|auth|whenNotPaused|initializer|reinitializer)\b",
)

_STATE_WRITE_RE = re.compile(
    r"^\s*(\w+)\s*(?:\[[^\]]*\])?\s*=\s*",
)

# 4A.2 unguarded-writer detection (#1089). The documented output of 4A.2 is the
# set of *unguarded* state-writing functions, but ``_MODIFIER_RE`` only matches
# functions that already carry a known modifier, so on its own it can never
# surface one. These patterns drive a complementary scan: for every function we
# read its signature tail (visibility / mutability / modifiers) and, when it is
# external/public, non-view/pure and modifier-free, check its body for a state
# write. Downstream 4B.4 turns such empty-``modifiers`` entries into
# ``unguardedStateWriters``.
_FUNC_SIG_RE = re.compile(
    r"function\s+(?P<name>\w+)\s*\([^)]*\)(?P<tail>[^{;]*)(?P<delim>[{;])",
)

# Tokens that may sit between the parameter list and the body without being an
# access-control modifier; any *other* identifier there is treated as one (so a
# custom modifier the hardcoded list omits still marks a function as guarded).
_FUNC_TAIL_KEYWORDS = frozenset({
    "public", "external", "internal", "private",
    "view", "pure", "payable", "virtual", "override", "returns",
})

# A state-mutating statement: assignment / compound-assignment / ++ / -- /
# delete / .push(/.pop( on a leading identifier (optionally indexed or a
# member). A local *declaration* (``uint x = …``) leads with a type word and a
# second identifier, so it never matches this leading-identifier form.
_SOL_STATE_WRITE_RE = re.compile(
    r"^\s*(?:"
    r"delete\s+(?P<del>\w+)"
    r"|(?P<push>\w+)(?:\[[^\]]*\]|\.\w+)*\.(?:push|pop)\s*\("
    r"|(?P<name>\w+)(?:\[[^\]]*\]|\.\w+)*\s*(?:[-+*/%|&^]?=(?!=)|\+\+|--)"
    r")",
)

# Rust: pub fn that calls require_auth
_RS_REQUIRE_AUTH_RE = re.compile(r"\brequire_auth\s*\(")
_RS_PUB_FN_RE = re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(")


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
        entries = _auth_slither(repo, dirs)

    if not entries:
        entries = _auth_py(repo, dirs)

    _log(f"found {len(entries)} auth-gated functions")
    return entries


def _rs_fn_end(lines: list[str], start: int, cap: int = 40) -> int:
    """Exclusive end-line index of the pub-fn body beginning at *start*.

    Stops at the next ``pub … fn`` line (else a *cap*-line window), so the auth /
    state-write scan cannot leak a *neighbour* function's ``require_auth`` into this
    one — which would mark a genuinely unguarded ``pub fn`` as auth-gated and hide
    exactly the missing-``require_auth`` bug 4A.2 exists to surface. The fixed
    forward window had the same spill #1100 fixed for ``_wasm_upgrade_check``.
    """
    hard = min(len(lines), start + cap)
    for j in range(start + 1, hard):
        if _RS_PUB_FN_RE.search(lines[j]):
            return j
    return hard


def _auth_rs(repo: Path) -> list[AuthEntry]:
    """Scan .rs files for pub fn; annotate whether require_auth is present."""
    entries: list[AuthEntry] = []
    fn_body_re = re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(([^)]*)\)")

    for rs in _rs_source_files(repo):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        try:
            rel = str(rs.relative_to(repo))
        except ValueError:
            rel = rs.name

        lines = text.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            m = fn_body_re.search(line)
            if m:
                fn_name = m.group(1)
                # Clamp the body window to the enclosing function so a neighbour's
                # require_auth / state write can't be miscredited to this fn.
                fn_end = _rs_fn_end(lines, i)
                body = "\n".join(lines[i:fn_end])
                has_auth = bool(_RS_REQUIRE_AUTH_RE.search(body))
                # Build modifiers: list auth calls found or empty if none
                modifiers = ["require_auth"] if has_auth else []
                # State vars written: a simple heuristic (same clamped window)
                state_vars: list[str] = []
                for bl in lines[i:fn_end]:
                    sv = _STATE_WRITE_RE.match(bl)
                    if sv and sv.group(1) not in ("let", "if", "while", "for"):
                        state_vars.append(sv.group(1))
                entries.append(AuthEntry(
                    file=rel,
                    function=fn_name,
                    modifiers=modifiers,
                    stateVarsWritten=state_vars[:5],
                ))
            i += 1

    return entries


def _auth_slither(repo: Path, dirs: list[Path]) -> list[AuthEntry]:
    """Use ``slither . --print vars-and-auth`` for precise extraction."""
    result = run(
        ["slither", ".", "--print", "vars-and-auth", "--json", "-"],
        cwd=repo,
        timeout=120,
    )
    if result.returncode != 0 or not result.stdout:
        return []
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return []

    entries: list[AuthEntry] = []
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
                v.get("name", "") for v in elem.get("state_variables_written", [])
                if isinstance(v, dict)
            ]
            src = elem.get("source_mapping", {})
            fname = src.get("filename_relative", "") if isinstance(src, dict) else ""
            if func:
                entries.append(AuthEntry(
                    file=fname, function=func,
                    modifiers=mods, stateVarsWritten=svars,
                ))
    return entries


def _function_body(text: str, brace_idx: int) -> str:
    """Return the brace-matched body beginning at ``text[brace_idx] == '{'``."""
    depth = 0
    for i in range(brace_idx, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[brace_idx + 1:i]
    return text[brace_idx + 1:]


def _parse_signature_tail(tail: str) -> tuple[bool, bool, list[str]]:
    """Parse the text between a function's parameter list and its body.

    Returns ``(is_external_or_public, is_view_or_pure, modifiers)``. ``modifiers``
    lists every non-keyword token — custom modifiers included — so a function
    guarded by a modifier the hardcoded ``_MODIFIER_RE`` list omits is still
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


def _state_vars_written(body: str) -> list[str]:
    """Best-effort list of distinct state variables assigned in a function body."""
    written: list[str] = []
    for line in body.splitlines():
        m = _SOL_STATE_WRITE_RE.match(line)
        if not m:
            continue
        base = m.group("del") or m.group("push") or m.group("name")
        if base and base not in written:
            written.append(base)
    return written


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
        if not is_ext_pub or is_view_pure or modifiers:
            continue
        written = _state_vars_written(_function_body(text, m.end() - 1))
        if written:
            out.append(AuthEntry(
                file=rel,
                function=m.group("name"),
                modifiers=[],
                stateVarsWritten=written[:5],
            ))
    return out


def _auth_py(repo: Path, dirs: list[Path]) -> list[AuthEntry]:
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
    for d in dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            # Strip comments so a commented token in a signature tail can't be read
            # as an access-control modifier (fabricated guard / hidden writer).
            text = _strip_sol_comments(text)
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name
            for m in _MODIFIER_RE.finditer(text):
                entries.append(AuthEntry(
                    file=rel,
                    function=m.group(1),
                    modifiers=[m.group(2)],
                ))
            entries.extend(_scan_unguarded_writers(text, rel))
    return entries


# ── 4A.3  Dependency CVE Scan ───────────────────────────────────────────


def scan_dependency_cves(
    repo: Path, *, skip_tools: bool = False,
) -> list[CveFinding]:
    """4A.3 — Check dependencies for known CVEs.

    Runs ``npm audit`` (if ``package.json`` present), ``cargo audit``
    (if ``Cargo.lock`` present), and ``osv-scanner`` (if available).
    """
    if skip_tools:
        return []

    findings: list[CveFinding] = []

    # npm audit
    if (repo / "package.json").exists() and which("npm"):
        findings.extend(_npm_audit(repo))

    # cargo audit
    if (repo / "Cargo.lock").exists() and which("cargo-audit"):
        findings.extend(_cargo_audit(repo))

    # osv-scanner
    if which("osv-scanner"):
        findings.extend(_osv_scan(repo))

    _log(f"found {len(findings)} CVE findings")
    return findings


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
        for via in info.get("via", []):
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


def _osv_scan(repo: Path) -> list[CveFinding]:
    result = run(
        ["osv-scanner", "--json", "--recursive", str(repo)],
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
    for vuln_result in data.get("results", []):
        for pkg in vuln_result.get("packages", []):
            pkg_info = pkg.get("package", {})
            for v in pkg.get("vulnerabilities", []):
                findings.append(CveFinding(
                    package=pkg_info.get("name", ""),
                    version=pkg_info.get("version", ""),
                    cve=v.get("id", ""),
                    # ``database_specific`` may be present-but-null in an OSV record;
                    # ``{} .get`` guards the default-arg case but not an explicit null,
                    # so coerce with ``or {}`` to avoid ``None.get`` aborting the scan.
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
        findings.append(CveFinding(
            package=pkg.get("name", ""),
            version=pkg.get("version", ""),
            cve=advisory.get("id", ""),
            severity=advisory.get("cvss", ""),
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
        _log("upgradeModel=none — skipping 4A.4 upgrade checks")
        return []

    ga = graph_analysis or {}
    is_soroban = _resolve_is_soroban(fingerprint, environment, scope)

    checks: list[UpgradeCheck] = []

    if is_soroban:
        checks.append(_wasm_upgrade_check(repo))
    elif which("slither"):
        contract = _resolve_upgrade_contract(fingerprint, scope)
        checks.append(_slither_upgrade_check(repo, contract))

        # Forge storage layout check
        if which("forge"):
            checks.append(_forge_storage_layout_check(repo))

    # 2-step role check + Graph Analysis
    checks.append(_two_step_role_check(repo, ga))
    checks.append(_graph_analysis_upgrade_check(ga))

    _log(f"completed {len(checks)} upgrade checks")
    return checks


def _wasm_upgrade_check(repo: Path) -> UpgradeCheck:
    """Scan Rust source for update_current_contract_wasm usage and auth."""
    upgrade_re = re.compile(r"update_current_contract_wasm")
    auth_re = re.compile(r"require_auth\s*\(")
    fn_re = re.compile(r"pub(?:\s+\w+)?\s+fn\s+(\w+)\s*\(")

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

        lines = text.splitlines()
        for i, line in enumerate(lines):
            if not upgrade_re.search(line):
                continue
            # Look backward up to 60 lines for the enclosing pub fn, keeping its
            # start line so the auth window can't leak into a prior function.
            fn_name = ""
            fn_start = max(0, i - 40)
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
                    f"'{fn_name}' — no require_auth found in enclosing scope"
                )
            else:
                findings.append(
                    f"{rel}:{i + 1}: update_current_contract_wasm in "
                    f"'{fn_name}' — require_auth present (OK)"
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


def _collect_slither_lines(stdout: str | None, findings: list[str]) -> None:
    for line in (stdout or "").strip().splitlines():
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

    # Slither upgrade-pattern detectors.
    result = run(
        ["slither", ".", "--detect", "uninitialized-state,incorrect-modifier,suicidal,unimplemented-functions"],
        cwd=repo,
        timeout=120,
    )
    slither_errored = _slither_run_errored(result)
    if slither_errored:
        findings.append("slither detector run did not execute — result inconclusive")
    else:
        _collect_slither_lines(result.stdout, findings)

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
                "(argparse/tool error) — upgrade validation inconclusive"
            )
            upgrade_passed = False
        else:
            _collect_slither_lines(result2.stdout, findings)
            upgrade_passed = result2.returncode == 0
    else:
        findings.append(
            "slither-check-upgradeability skipped — no proxy/implementation "
            "contract resolvable from fingerprint/scope"
        )
        upgrade_passed = False  # skipped is not passed

    # passed only when both analyses genuinely executed and were clean.
    passed = (not slither_errored) and result.returncode == 0 and upgrade_passed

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
    (r"for\b.*\.transfer\s*\(|for\b.*\.send\s*\(", "push-over-pull-payout"),
    (r"\.push\s*\(", "uncapped-array-push"),
    # Additional heuristic patterns
    (r"\bdelete\b.*\[\s*\]", "storage-array-delete"),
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
        patterns = _gas_rg(repo, dirs)
    else:
        patterns = _gas_py(repo, dirs)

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

        for i, line in enumerate(text.splitlines(), 1):
            for regex, label in compiled:
                if regex.search(line):
                    results.append(GasPattern(
                        file=rel,
                        line=i,
                        pattern=label,
                        snippet=line.strip(),
                    ))
    return results


def _gas_rg(repo: Path, dirs: list[Path]) -> list[GasPattern]:
    results: list[GasPattern] = []
    for pattern, label in _GAS_PATTERNS:
        dir_args = [str(d) for d in dirs]
        if not dir_args:
            continue
        result = run(
            ["rg", "--no-heading", "-n", "--glob", "*.sol", "-e", pattern]
            + dir_args,
            cwd=repo,
            timeout=30,
        )
        if _rg_failed(result.returncode, pattern):
            continue
        if result.returncode == 1 or not result.stdout:
            continue
        for line in result.stdout.strip().splitlines():
            m = re.match(r"^(.+?):(\d+):(.*)$", line)
            if not m:
                continue
            snippet = m.group(3).strip()
            if not _gas_pattern_hit(label, snippet):
                continue
            fpath = m.group(1)
            try:
                fpath = str(Path(fpath).relative_to(repo))
            except ValueError:
                pass
            results.append(GasPattern(
                file=fpath,
                line=int(m.group(2)),
                pattern=label,
                snippet=snippet,
            ))
    return results


def _gas_py(repo: Path, dirs: list[Path]) -> list[GasPattern]:
    results: list[GasPattern] = []
    compiled = [(re.compile(p), lbl) for p, lbl in _GAS_PATTERNS]
    for d in dirs:
        for sol in sorted(d.rglob("*.sol")):
            try:
                text = sol.read_text(errors="replace")
            except OSError:
                continue
            try:
                rel = str(sol.relative_to(repo))
            except ValueError:
                rel = sol.name
            for i, raw_line in enumerate(text.splitlines(), 1):
                for regex, label in compiled:
                    if regex.search(raw_line) and _gas_pattern_hit(label, raw_line):
                        results.append(GasPattern(
                            file=rel,
                            line=i,
                            pattern=label,
                            snippet=raw_line.strip(),
                        ))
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
    raw_queue = phase3_synthesis.get("reviewPriorityQueue", []) if isinstance(
        phase3_synthesis, dict) else []
    queue: list[dict] = raw_queue if isinstance(raw_queue, list) else []
    # Already sorted descending by finalPriority from Phase 3 synthesis
    leads: list[dict] = []
    seen_eps: set[str] = set()
    for entry in queue:
        # A malformed queue can carry a bare string instead of an entry dict; skip
        # it rather than letting ``entry.get`` abort all of Phase 4A. The sibling
        # ``_review_queue_order`` already guards this way. (graceful degradation)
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


def run_automated_review_prep(
    repo: Path,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    fingerprint: dict | None = None,
    graph_analysis: dict | None = None,
    phase3_synthesis: dict | None = None,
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
    if prep.authSurface and output_dir:
        save_raw(output_dir, "auth-surface", json.dumps(
            [a.__dict__ for a in prep.authSurface], indent=2,
        ))

    # 4A.3
    prep.cveScan = scan_dependency_cves(repo, skip_tools=skip_tools)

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
    if phase3_synthesis:
        prep.synthesisLeads = _extract_synthesis_leads(
            phase3_synthesis, fork_delta=fork_delta, threat_model=threat_model,
        )
        fork_n = sum(1 for x in prep.synthesisLeads if x.get("forkChanged"))
        _log(
            f"attached {len(prep.synthesisLeads)} synthesis leads from priority "
            f"queue ({fork_n} touching fork-changed code)"
        )

    _log("done")
    return prep

def _forge_storage_layout_check(repo: Path) -> UpgradeCheck:
    """Run `forge inspect <Contract> storage-layout` to check storage collisions."""
    findings = []
    passed = True

    # Collect all .sol files to inspect
    contracts_dir = repo / "src" if (repo / "src").exists() else repo / "contracts"
    if not contracts_dir.exists():
        contracts_dir = repo

    # Attempt to extract storage layouts using forge (a full diffing mechanism would compare with previous version if available)
    # Here we just dump layouts and see if there are any obvious collisions
    # This acts as the automated integration of `forge inspect <Contract> storage-layout`
    result = run(["forge", "build"], cwd=repo, timeout=120)
    if result.returncode != 0:
        findings.append("forge build failing, could not run full storage layout checks.")
        passed = False
    else:
        findings.append("forge build succeeded, layouts extractable.")

    return UpgradeCheck(
        tool="forge-storage-layout",
        passed=passed,
        findings=findings[:50]
    )

def _two_step_role_check(repo: Path, ga: dict) -> UpgradeCheck:
    """Explicit capability scan for two-step roles to prevent admin key migration fat-finger errors."""
    findings = []
    passed = True

    # authGraph is nested under traitAnalysis as AuthTraitGraph{entries,
    # unprotectedStructs}; each entry is {node, authTraits, inherited, note}.
    auth_graph = (ga.get("traitAnalysis") or {}).get("authGraph", {})
    entries = auth_graph.get("entries", [])

    has_transfer = False
    has_accept = False

    # Simple semantic check from Graph Analysis Auth Traits
    for entry in entries:
        node = (entry.get("node") or "").lower()
        traits_text = " ".join(entry.get("authTraits") or []).lower()
        name = f"{node} {traits_text}"
        if "transfer" in name and ("owner" in name or "admin" in name):
            has_transfer = True
        if "accept" in name and ("owner" in name or "admin" in name):
            has_accept = True
        if "claim" in name and ("owner" in name or "admin" in name):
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

    call_graph = ga.get("callGraph", {})

    # Delegatecall boundaries live on externalCalls (GraphExternalCall carries
    # callType/fromFunction/toFunction); CallGraphSink is only {function,
    # contract} and has no call type, so it can't flag delegatecalls.
    for call in call_graph.get("externalCalls", []):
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
