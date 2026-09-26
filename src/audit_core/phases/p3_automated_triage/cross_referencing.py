"""
Phase 3.2.2 — Cross-Referencing

Takes an existing ``triage.json`` (from 3.2.1) and enriches it by
cross-referencing findings against the threat model, attack surface,
and optional custom rules.  Promotes suspicious items to confirmed
leads when a cross-reference matches.

→ overwrites / enriches ``triage.json``
"""

from __future__ import annotations

import re
from dataclasses import replace
from pathlib import Path

from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.phases.p3_automated_triage.jev_triage import jev_row_fields
from audit_core.runner import log, save_raw

PHASE = "3.2.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── Rust / Soroban path helpers ────────────────────────────────────────────

_RS_SOURCE_DIRS = ("contracts", "crates", "src", "programs")

# ── Detector-level promotion overrides ────────────────────────────────────

# Detectors that ALWAYS promote to confirmed regardless of threat-model match.
# These have near-zero FP rates for in-scope DeFi contracts; a match anywhere
# in production code is worth manual review.
_HIGH_SIGNAL_DETECTORS: frozenset[str] = frozenset({
    # DASP-3: Arithmetic — rounding/precision bugs are reliably exploitable in DeFi
    "divide-before-multiply",
    "incorrect-equality",
    "tautology",
    # DASP-4: Unchecked return values — silent token-transfer failures
    "unchecked-transfer",
    "unchecked-send",
    # Critical control-flow
    "controlled-delegatecall",
    "msg-value-loop",
    "suicidal",
    # Stateful ETH reentrancy (distinct from the benign/events variants)
    "reentrancy-eth",
    # Arbitrary fund extraction
    "arbitrary-send-eth",
})

# Detectors that must NEVER be promoted, regardless of risk-cluster matches.
# These are Slither informational variants with near-zero exploitability:
#   reentrancy-benign  — Slither flags state changes after external calls when
#                        there is no exploitable state desync ("benign" by design)
#   reentrancy-events  — Only an event is emitted after an external call;
#                        event ordering is not a security vulnerability
_NEVER_PROMOTE_DETECTORS: frozenset[str] = frozenset({
    "reentrancy-benign",
    "reentrancy-events",
})

#: Detector-name substrings that mark a row as STYLE or GAS, whatever severity
#: the emitting tool assigned it.
#:
#: `should_promote` is a nine-way OR and every one of its terms is a FILE-level
#: or TEXT-level match — "this file is a top-risk contract", "this detector name
#: shares text with a hypothesis". None says anything about whether THIS finding
#: is a bug. With no class gate, once a file was interesting every nit in it
#: became a confirmed lead: on the Mochi run 1823 rows were promoted in one
#: pass, `suspicious` went to 0, and 847 of the 2322 confirmed leads were pure
#: style/gas — 425 `use-natspec`, 143 `gas-custom-errors`, 98 `explicit-types`.
#: 373 missing-NatSpec warnings were confirmed because they live in a file a p2
#: hypothesis mentions.
#:
#: A 2322-item prioritised queue is not a queue. Phase 4 reads `confirmedLeads`
#: to allocate manual-review effort, and promotion is the one triage decision
#: nothing downstream can undo (#2595, in this file). `_NEVER_PROMOTE_DETECTORS`
#: already exists for this purpose; it was keyed to two slither names, and the
#: gas/style packs from solhint, semgrep, aderyn and code-hygiene matched
#: nothing. Substrings, because those four tools spell the same class four
#: ways. (#3583)
_STYLE_GAS_MARKERS: tuple[str, ...] = (
    "natspec", "custom-error", "custom_error", "explicit-type", "global-import",
    "literal-instead-of-constant", "naming-convention", "ordering",
    "no-unused-import", "no-empty-blocks", "func-visibility", "var-name",
    "const-name", "contract-name", "event-name", "imports", "quotes",
    "max-line-length", "no-console", "compiler-version", "avoid-low-level",
    "gas-", "-gas", "performance", "optimization", "optimisation",
    "code-hygiene", "style", "immutable-states", "constable-states",
    "similar-names", "unused-state", "dead-code", "solc-version",
)


def is_style_or_gas(detector: str) -> bool:
    """True when a detector name marks a style or gas row. Pure. (#3583)"""
    name = str(detector or "").lower()
    return any(m in name for m in _STYLE_GAS_MARKERS)


def _style_or_gas(item) -> bool:
    """:func:`is_style_or_gas`, unless 3.2.1 recorded a model answer for the
    row: then the per-finding "style, gas or QA?" Noul decides, because a
    detector whose name is not on the list was carried as security. The
    substring verdict is what ``heuristicValue`` keeps. (Jev 3.7, #3777)"""
    sig = (getattr(item, "jevSignals", None) or {}).get("styleOrGas") or {}
    p = sig.get("jevProbability")
    if isinstance(p, (int, float)):
        from audit_core.phases.p3_automated_triage.jev_triage import STYLE_GAS_THRESHOLD

        return p >= STYLE_GAS_THRESHOLD
    return is_style_or_gas(item.detector)


def _in_scope_rs_files(repo, scope: dict) -> list[str]:
    """Return in-scope ``.rs`` file paths (relative to *repo*)."""
    from pathlib import Path as _P

    in_scope: list[str] = scope.get("inScope", [])
    out_scope: list[str] = scope.get("outOfScope", [])
    rs_files: list[str] = []
    for p in _P(str(repo)).rglob("*.rs"):
        rel = str(p.relative_to(repo))
        if any(seg in rel for seg in ("target/", "test/", "tests/")):
            continue
        if out_scope and any(o in rel for o in out_scope):
            continue
        if in_scope and not any(s in rel for s in in_scope):
            continue
        rs_files.append(rel)
    return sorted(rs_files)


# ── Slither printer helpers ────────────────────────────────────────────────


def run_slither_printers(
    repo, *, output_dir=None,
):
    """Run ``slither --print vars-and-auth`` and parse the output.

    Returns a dict with:
      - ``unguarded_writes``: list of ``{"function", "file"}``
      - ``high_complexity``:  always ``[]`` — kept for return-shape parity with
        :func:`scan_soroban_unguarded_writes`.  The ``--print human-summary``
        run that used to populate it was removed: its output was never consumed
        anywhere downstream and cost a full ~300 s Slither invocation per audit.
    """

    from audit_core.runner import (
        run_slither_json,
        slither_compile_flags,
        which,
    )

    result_data: dict = {"unguarded_writes": [], "high_complexity": []}

    if not which("slither"):
        _log("slither not found, skipping printer enrichment")
        return result_data

    import json as _json

    # ── vars-and-auth ───────────────────────────────────────────────
    cmd_va = ["slither", ".", "--print", "vars-and-auth",
              *slither_compile_flags(repo)]
    _log("slither --print vars-and-auth")
    # Report to a file, not to stdout: under ``--json -`` slither folds its own
    # diagnostics into the JSON document, so a crash before that document
    # exists leaves both streams empty and nothing to debug. (#3311)
    res, raw_json = run_slither_json(
        cmd_va, repo,
        output_dir=output_dir, raw_name="slither-vars-and-auth", timeout=300,
    )

    try:
        data = _json.loads(raw_json or "{}")
    except (_json.JSONDecodeError, TypeError):
        data = {}

    printers = data.get("results", {}).get("printers", [])
    for printer in printers:
        for el in printer.get("elements", []):
            name_value = el.get("name", "")
            src_file = (el.get("source_mapping") or {}).get(
                "filename_relative", "")

            # Current Slither emits ``vars-and-auth`` as ``pretty_table``
            # elements whose ``name`` is a dict:
            #   {"name": "<Contract>", "content": {"fields_names": [...],
            #    "rows": [[func, state_vars_written, msg_sender_conditions]]}}
            # The legacy string form ("... (no auth)") no longer occurs, so the
            # old ``name.lower()`` heuristic both crashed on the dict and, once
            # guarded, silently matched nothing. Parse the table instead: a row
            # that writes state variables but carries no ``msg.sender``
            # condition is an unguarded state write.
            if isinstance(name_value, dict):
                contract = name_value.get("name", "") or ""
                content = name_value.get("content") or {}
                fields = [str(f).lower() for f in (
                    content.get("fields_names") or [])]
                try:
                    i_fn = fields.index("function")
                    i_vars = next(
                        i for i, f in enumerate(fields)
                        if "state variable" in f
                    )
                    i_auth = next(
                        i for i, f in enumerate(fields)
                        if "msg.sender" in f
                    )
                except (ValueError, StopIteration):
                    continue

                for row in content.get("rows") or []:
                    if len(row) <= max(i_fn, i_vars, i_auth):
                        continue
                    written = str(row[i_vars]).strip()
                    guards = str(row[i_auth]).strip()
                    if written in ("", "[]"):
                        continue  # writes nothing — not a state write
                    if guards not in ("", "[]"):
                        continue  # guarded by a msg.sender condition
                    fn = str(row[i_fn]).strip()
                    # Slither synthesises these to model constant/immutable
                    # initialisation; they are declarations, not reachable
                    # unguarded state writes, and swamp the real signal.
                    if fn.startswith("slitherConstructor"):
                        continue
                    result_data["unguarded_writes"].append({
                        "function": f"{contract}.{fn}" if contract else fn,
                        "file": src_file,
                        "stateVariablesWritten": written,
                    })
                continue

            # Legacy string form, kept for older Slither releases.
            name_str = name_value if isinstance(name_value, str) else ""
            if "(no auth)" in name_str.lower() or "no modifier" in name_str.lower():
                result_data["unguarded_writes"].append({
                    "function": name_str,
                    "file": src_file,
                })

    # NOTE: the ``--print human-summary`` invocation was intentionally removed.
    # Its parsed ``high_complexity`` output was never consumed downstream, so the
    # extra ~300 s Slither run was pure waste.  ``high_complexity`` stays in the
    # returned shape (always empty) for parity with the Soroban scanner.

    total = len(result_data["unguarded_writes"])
    _log(f"slither printers: {total} enrichment entries")

    return result_data


# ── Soroban enrichment (replaces Slither printers for Rust repos) ──────────

import re as _re  # noqa: E402

_RE_RS_PUB_FN = _re.compile(
    r"pub\s+fn\s+(\w+)\s*\(([^)]*)\)", _re.MULTILINE,
)
_RE_RS_REQUIRE_AUTH = _re.compile(r"require_auth")
_RE_RS_STORAGE_WRITE = _re.compile(
    r"env\.storage\(\)\.\w+\(\)\.set\b",
)


def scan_soroban_unguarded_writes(
    repo, scope: dict, *, output_dir=None,
) -> dict:
    """Scan Soroban Rust sources for unguarded state-mutating functions.

    Returns the same shape as :func:`run_slither_printers`::

        {"unguarded_writes": [{"function", "file"}],
         "high_complexity": []}

    ``high_complexity`` is always empty — Rust doesn't have a direct
    equivalent of the Slither human-summary complexity metric.
    """
    from pathlib import Path as _P

    result_data: dict = {"unguarded_writes": [], "high_complexity": []}
    rs_files = _in_scope_rs_files(repo, scope)
    if not rs_files:
        _log("no in-scope .rs files, skipping Soroban enrichment")
        return result_data

    for rel in rs_files:
        fpath = _P(str(repo)) / rel
        try:
            src = fpath.read_text(errors="replace")
        except OSError:
            continue

        # Strip test modules
        cleaned = _re.sub(
            r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*", "", src, flags=_re.DOTALL,
        )

        for m in _RE_RS_PUB_FN.finditer(cleaned):
            name = m.group(1)
            # Find function body
            start = cleaned.find("{", m.end())
            if start == -1:
                continue
            depth = 0
            end = start
            for i in range(start, len(cleaned)):
                if cleaned[i] == "{":
                    depth += 1
                elif cleaned[i] == "}":
                    depth -= 1
                    if depth == 0:
                        end = i + 1
                        break
            body = cleaned[start:end]

            has_auth = bool(_RE_RS_REQUIRE_AUTH.search(body))
            has_storage_write = bool(_RE_RS_STORAGE_WRITE.search(body))

            if has_storage_write and not has_auth:
                result_data["unguarded_writes"].append({
                    "function": name,
                    "file": rel,
                })

    total = len(result_data["unguarded_writes"])
    _log(f"soroban enrichment: {total} unguarded state-mutating functions")

    if output_dir:
        lines = ["=== Soroban Unguarded Writes ===", ""]
        for ug in result_data["unguarded_writes"]:
            lines.append(f"  {ug['file']}::{ug['function']}")
        save_raw(output_dir, "soroban-unguarded-writes", "\n".join(lines))

    return result_data


# ── cross-reference helpers ────────────────────────────────────────────────

def match_risk_cluster(
    detector: str,
    file: str,
    reason: str,
    risk_clusters: list[dict],
) -> str:
    """Return the name of a matching risk cluster, or empty string."""
    if not risk_clusters:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for rc in risk_clusters:
        name = rc.get("name", "")
        if name and name.lower() in combined:
            return name
        # RiskCluster has no ``keywords``; match against the real fields.
        terms: list[str] = []
        if rc.get("description"):
            terms.extend(str(rc["description"]).lower().split())
        for key in ("risks", "relatedBoundaries"):
            for item in rc.get(key) or []:
                terms.append(str(item).lower())
        for term in terms:
            term = term.strip()
            # Whole-word match so a term like "mint" does not hit "minting" and
            # common short words don't auto-promote every finding. (#1048)
            if len(term) > 3 and _word_in(term, combined):
                return name
    return ""


# ── file / name matching helpers ───────────────────────────────────────────

_SRC_EXT_RE = re.compile(r"\.(sol|rs|vy|cairo|move|fe|huff|yul)$", re.IGNORECASE)


def _basename_stem(path: str) -> str:
    """Lower-cased basename with any source-file extension stripped."""
    base = path.replace("\\", "/").split("/")[-1].lower()
    return _SRC_EXT_RE.sub("", base)


def _file_ref_matches(a: str, b: str) -> bool:
    """True when two file / contract references denote the same source unit.

    Compares extension-stripped basenames for *equality*, so ``Token.sol`` no
    longer substring-matches ``MyToken.sol`` while a bare contract name
    (``Vault``) still matches its file (``src/Vault.sol``). (#1048)
    """
    if not a or not b:
        return False
    sa, sb = _basename_stem(a), _basename_stem(b)
    return bool(sa) and sa == sb


def _word_in(needle: str, haystack: str) -> bool:
    """Whole-word containment — ``mint`` does not match ``mintable``. (#1048)"""
    needle = needle.strip().lower()
    if not needle:
        return False
    return re.search(rf"\b{re.escape(needle)}\b", haystack.lower()) is not None


def _entry_point_stem(ep: str) -> str:
    """Reduce a reviewQueue ``entryPoint`` to a comparable file stem.

    ``entryPoint`` may be ``Contract.function``, a file path, ``File.sol``, or a
    tagged string.  The old code did ``replace(".", "/").split("/")[-1]``, which
    turned ``Vault.withdraw`` → ``withdraw`` and ``src/Vault.sol`` → ``sol``, so
    it never matched the filename-stem index. (#1043)
    """
    base = ep.replace("\\", "/").split("/")[-1]
    stripped = _SRC_EXT_RE.sub("", base)
    if stripped == base and "." in stripped:
        # No source extension → treat as Contract.func and keep the contract.
        stripped = stripped.split(".", 1)[0]
    return stripped.lower()


# Directory segments that mark a source file as a mock/test artifact.  A finding
# living under one of these must not drive production review-priority boosts.
_MOCK_TEST_SEGMENTS: frozenset[str] = frozenset({
    "mock", "mocks", "test", "tests", "testing",
})


def _is_mock_or_test_file(path: str) -> bool:
    """True when *path* sits under a mock/test directory.

    Used to keep mock findings out of the review-priority ``file_index``:
    ``mock/Token.sol`` and ``core/Token.sol`` share the basename stem ``token``,
    so without this a mock finding would inflate the production entry point's
    boost. (#1361)
    """
    norm = str(path).replace("\\", "/").lower()
    # Directory components only — a production file merely *named* test.sol in
    # src/ is not excluded, but anything under a mock/test dir is.
    directories = norm.split("/")[:-1]
    return any(seg in _MOCK_TEST_SEGMENTS for seg in directories)


def match_top_risk_contract(
    file: str,
    top_risk_contracts: list[dict],
) -> str:
    """Return the reason string if the file is in a top-risk contract."""
    if not top_risk_contracts:
        return ""
    for trc in top_risk_contracts:
        # AttackSurfaceEntry uses target/rationale (not contract/reason).
        contract = trc.get("target") or trc.get("contract", "")
        if contract and _file_ref_matches(contract, file):
            return trc.get("rationale") or trc.get("reason") or "top-risk contract"
    return ""


def match_critical_function(
    file: str,
    review_queue: list[dict],
) -> bool:
    """Return True if the file is in the review queue.

    Compares the file's extension-stripped basename stem against each
    ``entryPoint``'s resolved stem for *case-insensitive equality*.  The old
    case-sensitive bidirectional substring both over-matched (``Token`` promoted
    any ``MyToken.sol``) and under-matched (a lowercase ``vault`` never hit
    ``src/Vault.sol``). (#1048/#1043)
    """
    file_stem = _basename_stem(file)
    if not file_stem:
        return False
    for entry in review_queue:
        # ReviewQueueEntry exposes ``entryPoint`` (a path, a Contract.func
        # ref, or a tagged string) — not file/contract.
        ep = entry.get("entryPoint", "")
        if ep and _entry_point_stem(ep) == file_stem:
            return True
    return False


def _file_entry_path(entry: object) -> str:
    """The file path of a file-list entry, or ``""`` for an unusable one.

    ``zeroCoverage`` and ``valueCustody.direct`` entries may be plain paths or
    ``{"file": ...}`` dicts — the sibling ``triage_workflow._is_zero_coverage``
    was hardened for the dict shape in #1846; this module did a raw ``in``
    membership test and raised ``TypeError``, aborting the whole 3.2.2 pass.
    (#2607, #2705)
    """
    if isinstance(entry, dict):
        entry = entry.get("file", "")
    return entry if isinstance(entry, str) else ""


def is_zero_coverage(
    file: str,
    zero_coverage_files: list[str],
) -> bool:
    """Return True if the file is in a zero-coverage area."""
    for entry in zero_coverage_files:
        zc = _file_entry_path(entry)
        if not zc:
            continue
        if zc in file or file in zc:
            return True
    return False


def match_custom_rules(
    detector: str,
    file: str,
    reason: str,
    custom_rules: list[dict],
) -> str:
    """Match against user-supplied custom cross-reference rules.

    Each rule dict should have:
      - ``pattern``: substring to match against detector+reason+file
      - ``action``:  ``"promote"`` | ``"dismiss"`` | ``"flag"``
      - ``reason``:  human-readable reason

    Returns the rule reason if matched (for ``promote`` or ``flag``),
    or empty string if no match.
    """
    if not custom_rules:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for rule in custom_rules:
        pattern = rule.get("pattern", "").lower()
        if pattern and pattern in combined:
            action = rule.get("action", "flag")
            if action in ("promote", "flag"):
                return rule.get("reason", f"custom rule: {pattern}")
    return ""


def custom_rule_dismisses(
    detector: str,
    file: str,
    reason: str,
    custom_rules: list[dict],
) -> str:
    """Return dismissal reason if a custom rule says to dismiss."""
    if not custom_rules:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for rule in custom_rules:
        pattern = rule.get("pattern", "").lower()
        if pattern and pattern in combined:
            if rule.get("action", "") == "dismiss":
                return rule.get("reason", f"custom dismiss: {pattern}")
    return ""


# ── hypothesis matching ────────────────────────────────────────────────────

def match_hypothesis(
    detector: str,
    file: str,
    reason: str,
    hypotheses: list[dict],
) -> str:
    """Return the hypothesis description if a finding matches.

    Checks escalation paths and accumulation hypotheses from Phase 2
    threat-model ``hypotheses[]``.
    """
    if not hypotheses:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for hyp in hypotheses:
        desc = hyp.get("description") or hyp.get("hypothesis", "")
        # Hypothesis is {hypothesis, riskCluster, testStrategy} — there is no
        # `keywords` field, so derive keywords from the riskCluster label.
        keywords = [
            t for t in re.split(r"\W+", str(hyp.get("riskCluster", "")).lower())
            if len(t) > 4
        ]
        # Match by keywords first
        for kw in keywords:
            if kw in combined:
                return desc
        # Fallback: match by description tokens
        if desc:
            tokens = [t.lower() for t in desc.split() if len(t) > 4]
            matches = sum(1 for t in tokens if t in combined)
            if matches >= 2:
                return desc
    return ""


# ── invariant matching ─────────────────────────────────────────────────────

def match_invariant(
    detector: str,
    file: str,
    reason: str,
    invariants: dict,
) -> str:
    """Return the invariant description if a finding relates to a known invariant.

    Checks accounting, authorization, lifecycle, and economic invariants
    from ``invariants.json``.
    """
    if not invariants:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for category in ("accounting", "authorization", "lifecycle", "economic"):
        # A JSON `null` category value (or null description/related below)
        # defeats the ``.get(k, default)`` default, so coerce each shape. (#1847)
        for inv in (invariants.get(category) or []):
            inv_desc = (inv.get("description") or "").lower()
            related = inv.get("related") or []
            # Match by related keywords.  Whole-word, like the sibling
            # ``find_invariants_threatened_by_triage``: a raw substring test with
            # no length floor let a one-character ``related`` entry match every
            # finding and auto-promote it. (#1048, #2608)
            for rel in related:
                if rel and _word_in(str(rel), combined):
                    return inv.get("description") or ""
            # Match by description tokens
            tokens = [t for t in inv_desc.split() if len(t) > 4]
            matches = sum(1 for t in tokens if t in combined)
            if matches >= 2:
                return inv.get("description") or ""
    return ""


# ── attack tree leaf matching ──────────────────────────────────────────────

def _collect_leaves(node: dict) -> list[dict]:
    """Recursively collect all leaf nodes from an attack tree node.

    A leaf is any *childless* node — matching ``_walk_leaves`` used by
    coverage scoring.  Keying on ``type == "LEAF"`` alone made attack-tree
    promotion silently dead for trees whose leaves keep the default
    ``type == "OR"`` while coverage still counted them (#1045).
    """
    if not node:
        return []
    children = node.get("children", [])
    if not children:
        return [node]
    leaves: list[dict] = []
    for child in children:
        leaves.extend(_collect_leaves(child))
    return leaves


def match_attack_tree(
    detector: str,
    file: str,
    reason: str,
    attack_trees: list[dict],
) -> str:
    """Return the attack tree leaf goal if a finding matches.

    Walks all attack trees, collects LEAF nodes, and checks whether the
    finding's detector/file/reason overlaps with the leaf's goal or
    description keywords.  Returns the leaf goal string on match, or
    empty string.
    """
    if not attack_trees:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for tree in attack_trees:
        root = tree.get("root", {})
        for leaf in _collect_leaves(root):
            goal = leaf.get("goal", "")
            desc = leaf.get("description", "")
            # Tokenise goal into keywords (words > 4 chars)
            tokens = [t.lower() for t in goal.split() if len(t) > 4]
            token_hits = sum(1 for t in tokens if t in combined)
            if token_hits >= 2:
                tree_id = tree.get("id", tree.get("protocolType", ""))
                return f"{goal} [tree:{tree_id}]"
            # Also check description tokens
            if desc:
                desc_tokens = [t.lower() for t in desc.split() if len(t) > 4]
                desc_hits = sum(1 for t in desc_tokens if t in combined)
                if desc_hits >= 2:
                    tree_id = tree.get("id", tree.get("protocolType", ""))
                    return f"{goal} [tree:{tree_id}]"
    return ""


# ── privilege matrix matching ──────────────────────────────────────────────

def match_privilege_matrix(
    detector: str,
    file: str,
    reason: str,
    privilege_matrix: list[dict],
) -> str:
    """Return a reason string if the finding affects a privileged function.

    Checks whether the finding's file/detector/reason mentions a function
    or actor from the privilege matrix.  Prioritises entries that can
    steal/freeze/brick funds.
    """
    if not privilege_matrix:
        return ""
    combined = f"{detector} {reason} {file}".lower()
    for entry in privilege_matrix:
        func = entry.get("function", "")
        actor = entry.get("actor", "")
        if not func:
            continue
        # Match the function name as a whole word so "mint" does not hit
        # "minting" and short names don't auto-promote every finding. (#1048)
        if _word_in(func, combined):
            impact_parts: list[str] = []
            if entry.get("canSteal"):
                impact_parts.append("canSteal")
            if entry.get("canFreeze"):
                impact_parts.append("canFreeze")
            if entry.get("canBrick"):
                impact_parts.append("canBrick")
            impact = ", ".join(impact_parts) if impact_parts else "privileged"
            return f"affects privileged function '{func}' (actor={actor}, {impact})"
    return ""


# ── recon exploit matching ─────────────────────────────────────────────────

def match_recon_exploit(
    detector: str,
    file: str,
    reason: str,
    related_exploits: list[dict],
) -> str:
    """Return exploit info if the finding matches a known historical exploit.

    Cross-references the detector/reason with the ``category`` and
    ``relevance`` fields of ``recon.json → relatedExploits[]``.
    """
    if not related_exploits:
        return ""
    combined = f"{detector} {reason}".lower()
    for exploit in related_exploits:
        category = exploit.get("category", "").lower()
        relevance = exploit.get("relevance", "").lower()
        protocol = exploit.get("protocol", "")
        if not category:
            continue
        # Match category keywords in the finding.  A single overlapping token
        # from a multi-word category ("oracle" out of "oracle manipulation")
        # is too weak to auto-confirm a lead, so require every token of a
        # multi-word category to hit; a single-word category (its one token
        # being the whole category) is already a full-category match. (#1049)
        # ``min_hits`` is the full token count, as the comment above states — a
        # ``2 if len(cat_tokens) >= 2 else 1`` floor accepted 2-of-N for a
        # 3+-token category, contradicting it. (#2763)
        cat_tokens = [t for t in category.split() if len(t) > 3]
        hits = sum(1 for t in cat_tokens if t in combined)
        min_hits = len(cat_tokens)
        if cat_tokens and hits >= min_hits:
            return f"matches historical exploit on {protocol} ({category})"
        # Also check relevance field
        if relevance:
            rel_tokens = [t for t in relevance.split() if len(t) > 4]
            rel_hits = sum(1 for t in rel_tokens if t in combined)
            if rel_hits >= 2:
                return f"matches historical exploit on {protocol} ({category})"
    return ""


# ── cross-reference result for a single item ──────────────────────────────

class CrossRefResult:
    """Collects all cross-reference matches for a single finding."""

    __slots__ = (
        "risk_cluster",
        "top_risk_reason",
        "is_critical",
        "in_zero_coverage",
        "custom_rule_reason",
        "custom_dismiss_reason",
        "hypothesis_match",
        "invariant_match",
        "attack_tree_match",
        "privilege_matrix_match",
        "recon_exploit_match",
    )

    def __init__(self) -> None:
        self.risk_cluster: str = ""
        self.top_risk_reason: str = ""
        self.is_critical: bool = False
        self.in_zero_coverage: bool = False
        self.custom_rule_reason: str = ""
        self.custom_dismiss_reason: str = ""
        self.hypothesis_match: str = ""
        self.invariant_match: str = ""
        self.attack_tree_match: str = ""
        self.privilege_matrix_match: str = ""
        self.recon_exploit_match: str = ""

    @property
    def should_promote(self) -> bool:
        """True if any cross-reference says this should be confirmed."""
        return bool(
            self.risk_cluster
            or self.top_risk_reason
            or self.is_critical
            or self.custom_rule_reason
            or self.hypothesis_match
            or self.invariant_match
            or self.attack_tree_match
            or self.privilege_matrix_match
            or self.recon_exploit_match
        )

    def promotion_reason(self) -> str:
        parts: list[str] = []
        if self.risk_cluster:
            parts.append(f"matches risk cluster '{self.risk_cluster}'")
        if self.top_risk_reason:
            parts.append(f"in top-risk contract ({self.top_risk_reason})")
        if self.is_critical:
            parts.append("affects critical function on review queue")
        if self.in_zero_coverage:
            parts.append("in zero-coverage area, can't dismiss")
        if self.custom_rule_reason:
            parts.append(f"custom rule: {self.custom_rule_reason}")
        if self.hypothesis_match:
            parts.append(f"confirms hypothesis: {self.hypothesis_match[:80]}")
        if self.invariant_match:
            parts.append(f"relates to invariant: {self.invariant_match[:80]}")
        if self.attack_tree_match:
            parts.append(f"confirms attack tree leaf: {self.attack_tree_match[:80]}")
        if self.privilege_matrix_match:
            parts.append(self.privilege_matrix_match[:100])
        if self.recon_exploit_match:
            parts.append(self.recon_exploit_match[:100])
        return "; ".join(parts) if parts else ""

    def confidence_score(self) -> float:
        """Return 0.0–1.0 weighted confidence based on cross-ref evidence.

        Each dimension has a calibrated weight reflecting its predictive
        value for true-positive findings.  ``custom_dismiss_reason``
        *reduces* confidence (it's counter-evidence).
        """
        _WEIGHTS: dict[str, float] = {
            "attack_tree_match":       0.25,
            "hypothesis_match":        0.20,
            "invariant_match":         0.20,
            "recon_exploit_match":     0.15,
            "risk_cluster":            0.10,
            "privilege_matrix_match":  0.10,
            "custom_rule_reason":      0.10,
            "is_critical":             0.05,
            "top_risk_reason":         0.05,
            "in_zero_coverage":        0.03,
            "custom_dismiss_reason":  -0.15,
        }
        score = sum(
            w for attr, w in _WEIGHTS.items() if getattr(self, attr)
        )
        return round(min(max(score, 0.0), 1.0), 2)


def cross_reference_item(
    detector: str,
    file: str,
    reason: str,
    *,
    risk_clusters: list[dict],
    top_risk_contracts: list[dict],
    review_queue: list[dict],
    zero_coverage_files: list[str],
    custom_rules: list[dict],
    hypotheses: list[dict] | None = None,
    invariants: dict | None = None,
    attack_trees: list[dict] | None = None,
    privilege_matrix: list[dict] | None = None,
    related_exploits: list[dict] | None = None,
) -> CrossRefResult:
    """Run all cross-reference checks on a single item."""
    result = CrossRefResult()
    result.risk_cluster = match_risk_cluster(
        detector, file, reason, risk_clusters,
    )
    result.top_risk_reason = match_top_risk_contract(file, top_risk_contracts)
    result.is_critical = match_critical_function(file, review_queue)
    result.in_zero_coverage = is_zero_coverage(file, zero_coverage_files)
    result.custom_rule_reason = match_custom_rules(
        detector, file, reason, custom_rules,
    )
    result.custom_dismiss_reason = custom_rule_dismisses(
        detector, file, reason, custom_rules,
    )
    result.hypothesis_match = match_hypothesis(
        detector, file, reason, hypotheses or [],
    )
    result.invariant_match = match_invariant(
        detector, file, reason, invariants or {},
    )
    result.attack_tree_match = match_attack_tree(
        detector, file, reason, attack_trees or [],
    )
    result.privilege_matrix_match = match_privilege_matrix(
        detector, file, reason, privilege_matrix or [],
    )
    result.recon_exploit_match = match_recon_exploit(
        detector, file, reason, related_exploits or [],
    )
    return result


# ── typed-model (Jev) threat pairing (3.10) and confidence (3.11) ──────────
#
# Every text matcher above is a token overlap between the finding's text and a
# threat-model item, and the module docstring for `_STYLE_GAS_MARKERS` says
# what that cost: 1823 rows promoted in one pass. With TYPESAFE_API_KEY set,
# each pairing a matcher proposes is put to the model as "does this finding
# threaten this item?", over the finding's code. A pairing the model rejects no
# longer counts toward promotion; `matchesRiskCluster` itself is never written
# from an answer. Off without a key: every helper returns the heuristic.

#: CrossRefResult attribute → the threat-item kind named in the question.
_PAIRABLE: dict[str, str] = {
    "risk_cluster": "risk cluster",
    "hypothesis_match": "threat hypothesis",
    "invariant_match": "invariant",
    "attack_tree_match": "attack-tree leaf",
    "privilege_matrix_match": "privileged power",
    "recon_exploit_match": "historical exploit",
}


def ask_jev_threat_pairs(js, repo: Path | None, items: list, xrefs: dict[int, CrossRefResult]
                         ) -> tuple[dict[int, dict[str, object]], list]:
    """Ask every proposed (finding, threat item) pair, one request per file.

    Returns ``(pairs, results)`` with ``pairs[id(item)][attr] = JevAnswer``.
    """
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    out: dict[int, dict[str, object]] = {}
    if js is None or not js.enabled:
        return out, []
    by_file: dict[str, list] = {}
    for it in items:
        xr = xrefs.get(id(it))
        if xr is not None and any(getattr(xr, a) for a in _PAIRABLE):
            by_file.setdefault(it.file or "", []).append(it)
    groups, meta = [], []
    for file, its in sorted(by_file.items()):
        its = sorted(its, key=lambda i: (i.line, i.detector))
        fid = {id(it): f"F{n + 1}" for n, it in enumerate(its)}

        def _build(part: list, _file: str = file, _fid: dict = fid) -> dict:
            return jt.file_state(repo, _file, [
                jt.finding_view(repo, {"detector": it.detector, "tool": it.tool,
                                       "line": it.line, "severity": it.severity,
                                       "reason": jt.strip_reasoning(it.reason),
                                       "file": it.file}, _fid[id(it)])
                for it in part])

        for part in jt.chunk(its, _build):
            qs: dict = {}
            for it in part:
                xr = xrefs[id(it)]
                for attr, kind in _PAIRABLE.items():
                    item = getattr(xr, attr)
                    if item:
                        qs[f"{fid[id(it)]}.{attr}"] = jt.threat_pair_q(fid[id(it)], kind, str(item)[:300])
            groups.append((_build(part), qs, f"{jt.P3_DIR}/triage.json#xref[{jt.rel_path(repo, file)}]"))
            meta.append((part, fid))
    results = jt.ask_file_groups(js, groups)
    for res, (part, fid) in zip(results, meta):
        if not res.ok:
            continue
        for it in part:
            got = {a: ans for a in _PAIRABLE if (ans := res.get(f"{fid[id(it)]}.{a}")) is not None}
            if got:
                out[id(it)] = got
    return out, results


def _jev_filtered(xref: CrossRefResult, pairs: dict | None) -> CrossRefResult:
    """*xref* with every pairing the model rejected removed. Pure. (3.10)"""
    if not pairs:
        return xref
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    out = CrossRefResult()
    for attr in CrossRefResult.__slots__:
        setattr(out, attr, getattr(xref, attr))
    for attr, ans in pairs.items():
        if not ans.holds(jt.THREAT_PAIR_THRESHOLD):
            setattr(out, attr, "")
    return out


def _jev_xref(item, xref: CrossRefResult, pairs: dict | None) -> float:
    """The row's confidence, and its threat signals. (3.10, 3.11)

    Without a model answer this is today's ``max(upstream, xref)`` (#1042).
    With one, the 3.8 true-positive probability and the strongest accepted
    3.10 pairing are combined under the provisional bench weights, and the
    ``max()`` value is kept beside it as ``heuristicValue``.
    """
    heuristic = max(item.confidence, xref.confidence_score())
    tp = getattr(item, "jevProbability", None)
    if not pairs and tp is None:
        return heuristic
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    if pairs:
        item.jevSignals = {**item.jevSignals, "threat": [
            jt.prov(ans, kind=_PAIRABLE[a], item=str(getattr(xref, a))[:200])
            for a, ans in pairs.items()]}
        item.heuristicValue = {**item.heuristicValue, "threat": {
            _PAIRABLE[a]: str(getattr(xref, a))[:200] for a in pairs}}
    best = max((float(ans.probability or 0.0) for ans in (pairs or {}).values()),
               default=None)
    if tp is None:
        conf = best if best is not None else heuristic
    elif best is None:
        conf = float(tp)
    else:
        conf = jt.XREF_TP_WEIGHT * float(tp) + jt.XREF_PAIR_WEIGHT * best
    item.heuristicValue = {**item.heuristicValue, "confidence": heuristic}
    return round(min(max(conf, 0.0), 1.0), 4)


def _jev_tp_agrees(item) -> bool:
    """3.8 agreement: a promotion needs the true-positive probability too."""
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    tp = getattr(item, "jevProbability", None)
    return tp is None or float(tp) >= jt.TP_THRESHOLD


# ── orchestrator ───────────────────────────────────────────────────────────

def run_cross_referencing(
    triage: dict,
    threat_model: dict,
    attack_surface: dict,
    fingerprint: dict,
    *,
    repo: Path | None = None,
    custom_rules: list[dict] | None = None,
    recon: dict | None = None,
    invariants: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> Triage:
    """Phase 3.2.2 — cross-referencing.

    Takes an existing triage (from 3.2.1) and enriches it:

    1. Re-evaluates suspicious items — promotes to confirmed when
       they match a risk cluster, top-risk contract, or critical function.
    2. Annotates zero-coverage items that can't be dismissed.
    3. Applies custom cross-reference rules (promote / dismiss / flag).
    4. Adds extra review targets for top-risk contracts not already tracked.
    5. Optionally runs Slither printers (Solidity) or Soroban source scan
       (Rust) for auth-guard enrichment.

    Returns a new :class:`Triage`.
    """
    _log("starting cross-referencing")

    # ── optional enrichment (Slither for Solidity, source scan for Soroban)
    printer_data: dict = {"unguarded_writes": [], "high_complexity": []}
    framework = (fingerprint.get("framework") or "").lower()
    is_soroban = framework == "soroban"
    if repo is not None and not skip_tools:
        if is_soroban:
            printer_data = scan_soroban_unguarded_writes(
                repo, {}, output_dir=output_dir,
            )
        else:
            printer_data = run_slither_printers(repo, output_dir=output_dir)

    rules = custom_rules or []

    # ── gather context ──────────────────────────────────────────────────
    risk_clusters = threat_model.get("riskClusters", [])
    review_queue = threat_model.get("reviewQueue", [])
    # attack-surface.json exposes the top-risk contracts under ``attackSurface``
    # (AttackSurfaceEntry: target/priority/rationale), not ``topRiskContracts``.
    top_risk_contracts = (
        attack_surface.get("attackSurface")
        or attack_surface.get("topRiskContracts")
        or []
    )
    # A JSON `null` testCoverage (or null zeroCoverage) defeats the
    # ``.get(k, default)`` default and would crash the whole cross-reference, so
    # coerce each level with ``or {}`` / ``or []``. (#1847)
    zero_coverage = (
        (attack_surface.get("testCoverage") or {}).get("zeroCoverage")
        or (fingerprint.get("testCoverage") or {}).get("zeroCoverage")
        or []
    )
    hypotheses = threat_model.get("hypotheses", [])
    invariants_data = invariants if invariants is not None else threat_model.get("invariants", {})
    attack_trees = threat_model.get("attackTrees", [])
    privilege_matrix = threat_model.get("privilegeMatrix", [])
    related_exploits = (recon or {}).get("relatedExploits", [])

    # ── load existing triage lists ──────────────────────────────────────
    existing_confirmed = [
        ConfirmedLead(**c) for c in triage.get("confirmedLeads", [])
    ]
    existing_suspicious = [
        SuspiciousItem(**s) for s in triage.get("suspicious", [])
    ]
    existing_dismissed = triage.get("dismissed", [])
    existing_extra = triage.get("extraReviewTargets", [])
    existing_notes = triage.get("notes", "")

    _log(
        f"input: {len(existing_confirmed)} confirmed, "
        f"{len(existing_suspicious)} suspicious, "
        f"{len(existing_dismissed)} dismissed"
    )

    def _xref(it) -> CrossRefResult:
        return cross_reference_item(
            it.detector, it.file, it.reason,
            risk_clusters=risk_clusters,
            top_risk_contracts=top_risk_contracts,
            review_queue=review_queue,
            zero_coverage_files=zero_coverage,
            custom_rules=rules,
            hypotheses=hypotheses,
            invariants=invariants_data,
            attack_trees=attack_trees,
            privilege_matrix=privilege_matrix,
            related_exploits=related_exploits,
        )

    # ── typed-model threat pairing (Jev 3.10); empty without a key ─────
    from audit_core import jev
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    js = jev.session(jt.jev_root(output_dir), phase=jt.PHASE)
    jpairs: dict[int, dict] = {}
    jresults: list = []
    if js.enabled:
        pairable = [*existing_confirmed, *existing_suspicious]
        jpairs, jresults = ask_jev_threat_pairs(
            js, jt.resolve_repo(repo, output_dir), pairable,
            {id(it): _xref(it) for it in pairable})

    # ── re-evaluate confirmed leads (enrich reasons) ────────────────────
    enriched_confirmed: list[ConfirmedLead] = []
    for c in existing_confirmed:
        xref = cross_reference_item(
            c.detector, c.file, c.reason,
            risk_clusters=risk_clusters,
            top_risk_contracts=top_risk_contracts,
            review_queue=review_queue,
            zero_coverage_files=zero_coverage,
            custom_rules=rules,
            hypotheses=hypotheses,
            invariants=invariants_data,
            attack_trees=attack_trees,
            privilege_matrix=privilege_matrix,
            related_exploits=related_exploits,
        )
        # Merge new cross-ref info into existing reason
        new_parts: list[str] = []
        if xref.top_risk_reason and "top-risk" not in c.reason:
            new_parts.append(f"in top-risk contract ({xref.top_risk_reason})")
        if xref.in_zero_coverage and "zero-coverage" not in c.reason:
            new_parts.append("in zero-coverage area")
        if xref.custom_rule_reason:
            new_parts.append(f"custom rule: {xref.custom_rule_reason}")
        if xref.hypothesis_match and "hypothesis" not in c.reason:
            new_parts.append(f"confirms hypothesis: {xref.hypothesis_match[:80]}")
        if xref.invariant_match and "invariant" not in c.reason:
            new_parts.append(f"relates to invariant: {xref.invariant_match[:80]}")
        if xref.attack_tree_match and "attack tree" not in c.reason:
            new_parts.append(f"confirms attack tree leaf: {xref.attack_tree_match[:80]}")
        if xref.privilege_matrix_match and "privileged" not in c.reason:
            new_parts.append(xref.privilege_matrix_match[:100])
        if xref.recon_exploit_match and "exploit" not in c.reason:
            new_parts.append(xref.recon_exploit_match[:100])

        reason = c.reason
        if new_parts:
            reason = reason + "; " + "; ".join(new_parts) if reason else "; ".join(new_parts)

        cluster = c.matchesRiskCluster or xref.risk_cluster
        # ``replace`` rather than a field-by-field rebuild: the explicit form
        # silently dropped ``llmReasoning`` and ``tool`` — data 3.2.1 writes and
        # 3.2.3 reads — and would drop any field added later. (#2755)
        enriched_confirmed.append(replace(
            c,
            matchesRiskCluster=cluster,
            reason=reason,
            confidence=_jev_xref(c, xref, jpairs.get(id(c))),
        ))

    # ── build unguarded-write file set from printers ──────────────────
    unguarded_files: set[str] = set()
    for ug in printer_data.get("unguarded_writes", []):
        f = ug.get("file", "")
        if f:
            unguarded_files.add(f)

    # ── re-evaluate suspicious items ────────────────────────────────────
    promoted: list[ConfirmedLead] = []
    remaining_suspicious: list[SuspiciousItem] = []
    newly_dismissed: list[DismissedItem] = []
    promoted_count = 0

    for s in existing_suspicious:
        # Custom "dismiss" rule wins outright.  A user who wrote an explicit
        # dismiss rule for this pattern wants it suppressed entirely — ahead of
        # any promotion, high-signal, or never-promote handling.  Previously
        # "dismiss" only subtracted confidence and the item could still be
        # promoted by a cluster match. (#1046)
        dismiss_reason = custom_rule_dismisses(s.detector, s.file, s.reason, rules)
        if dismiss_reason:
            newly_dismissed.append(DismissedItem(
                detector=s.detector,
                file=s.file,
                line=s.line,
                dismissalReason=dismiss_reason,
                # Carried, not dropped: 3.2.3 reads the reasoning 3.2.1
                # attached to the item. (#2755)
                llmReasoning=s.llmReasoning,
                # So are the model answers, which bugbench reads. (#3850)
                **jev_row_fields(s),
            ))
            continue

        # Hard block: never promote informational reentrancy variants even
        # if they match a risk cluster.  Emitting an event (or any benign
        # state change) after an external call is not an exploitable desync.
        if s.detector in _NEVER_PROMOTE_DETECTORS:
            remaining_suspicious.append(s)
            continue
        # A style or gas row is never promoted by a FILE-level cross-reference.
        # Only an explicit custom rule or a high-signal detector can lift one,
        # and neither of those is a proximity match. (#3583)
        if _style_or_gas(s) and s.detector not in _HIGH_SIGNAL_DETECTORS:
            remaining_suspicious.append(s)
            continue

        xref = cross_reference_item(
            s.detector, s.file, s.reason,
            risk_clusters=risk_clusters,
            top_risk_contracts=top_risk_contracts,
            review_queue=review_queue,
            zero_coverage_files=zero_coverage,
            custom_rules=rules,
            hypotheses=hypotheses,
            invariants=invariants_data,
            attack_trees=attack_trees,
            privilege_matrix=privilege_matrix,
            related_exploits=related_exploits,
        )

        # Check if finding is in an unguarded write function
        in_unguarded = any(_file_ref_matches(uf, s.file) for uf in unguarded_files)

        # Hard promote: high-signal detectors with near-zero FP rate don't need
        # a threat-model cross-ref to justify manual review.
        high_signal_reason = ""
        if s.detector in _HIGH_SIGNAL_DETECTORS:
            high_signal_reason = (
                f"high-signal detector '{s.detector}': "
                "near-zero FP rate in DeFi. Warrants manual review"
            )

        # A pairing the model rejected stops counting; the true-positive
        # probability must agree with any promotion. Both no-ops without a
        # key. (Jev 3.10, 3.8)
        pairs = jpairs.get(id(s))
        conf = _jev_xref(s, xref, pairs)
        xref_h, xref = xref, _jev_filtered(xref, pairs)
        if (xref.should_promote or in_unguarded or high_signal_reason) \
                and _jev_tp_agrees(s):
            promo_reason = xref.promotion_reason()
            if high_signal_reason:
                promo_reason = (
                    f"{promo_reason}; {high_signal_reason}"
                    if promo_reason else high_signal_reason
                )
            if in_unguarded:
                if is_soroban:
                    ug_note = "in unguarded state-mutating function (soroban require_auth scan)"
                else:
                    ug_note = "in unguarded state-mutating function (slither vars-and-auth)"
                promo_reason = f"{promo_reason}; {ug_note}" if promo_reason else ug_note
            promoted.append(ConfirmedLead(
                detector=s.detector,
                file=s.file,
                line=s.line,
                # Promotion changes the item's class, not its severity — and
                # dropping it here is what left 261 of 261 confirmed leads with
                # nothing for phase 4 to order on. (#3652)
                severity=s.severity,
                matchesRiskCluster=xref_h.risk_cluster,  # never from a model answer
                reason=promo_reason,
                # Never drop below the upstream confidence — cross-ref evidence
                # can only raise it. An item with no matching cross-ref must not
                # have its confidence overwritten to 0.0. (#1042)
                confidence=conf,
                category=s.category,
                correlationGroup=s.correlationGroup,
                # Promotion changes the item's *class*, not its provenance: the
                # reasoning and reporting tool 3.2.1 recorded must survive it,
                # or 3.2.3's independent-corroboration check loses its input.
                # (#1051, #2755)
                llmReasoning=s.llmReasoning,
                tool=s.tool,
                **jev_row_fields(s),
            ))
            promoted_count += 1
        else:
            # Enrich reason with zero-coverage note if applicable
            reason = s.reason
            if xref.in_zero_coverage and "zero-coverage" not in reason:
                reason += ", in zero-coverage area"
            # ``replace`` rather than a field-by-field rebuild, so ``llmReasoning``
            # / ``tool`` (and any field added later) survive. (#2755)
            remaining_suspicious.append(replace(
                s,
                reason=reason,
                # Preserve the upstream confidence; a suspicious item matching
                # no cross-ref must not silently drop to 0.0. (#1042)
                confidence=conf,
            ))

    _log(
        f"promoted {promoted_count} suspicious to confirmed"
        + (f", dismissed {len(newly_dismissed)} via custom rules"
           if newly_dismissed else "")
    )

    # ── merge confirmed lists ───────────────────────────────────────────
    all_confirmed = enriched_confirmed + promoted

    # ── carry forward dismissed + newly dismissed by custom rules ───────
    all_dismissed = [
        _reconstruct_dismissed(d) for d in existing_dismissed
    ] + newly_dismissed

    # ── extra review targets: add top-risk contracts not yet tracked ────
    # Dedup by extension-stripped basename stem, not exact string: tracked_files
    # holds full paths (``src/Vault.sol``) while a top-risk ``contract`` is often
    # a bare name or basename (``Vault`` / ``Vault.sol``), so exact membership
    # let the same source unit through as a duplicate target. (#1039)
    tracked_files = set()
    for c in all_confirmed:
        tracked_files.add(c.file)
    for s in remaining_suspicious:
        tracked_files.add(s.file)
    # ``e.get(...)`` is evaluated on ``e`` before the default expression is even
    # considered, so the old ``e.get("file", e if isinstance(e, str) else "")``
    # raised AttributeError on a bare-string entry instead of taking its
    # ``isinstance`` branch — the branch was unreachable. Dispatch on the shape
    # first. (#2756)
    normalised_extra: list[ExtraReviewTarget] = [
        _reconstruct_extra_target(e) for e in existing_extra
    ]
    for target in normalised_extra:
        if target.file:
            tracked_files.add(target.file)
    tracked_stems: set[str] = {_basename_stem(f) for f in tracked_files if f}

    extra_review: list[ExtraReviewTarget] = list(normalised_extra)
    # Newly-added top-risk targets dedup against each other by *full path*, not
    # stem: two distinct source units that merely share a basename
    # (``core/Vault.sol`` vs ``periphery/Vault.sol``) must both survive. Folding
    # each added stem back into ``tracked_stems`` collapsed them into one. (#1039)
    added_top_risk_paths: set[str] = set()
    for trc in top_risk_contracts:
        contract = trc.get("target") or trc.get("contract", "")
        trc_reason = trc.get("rationale") or trc.get("reason", "")
        if not contract:
            continue
        # Suppress against confirmed / suspicious / existing-extra by stem: those
        # hold full paths while a top-risk ``contract`` is often a bare name or
        # basename, so exact membership would let the same unit through. (#1039)
        stem = _basename_stem(contract)
        if stem and stem in tracked_stems:
            continue
        # Only skip an *exact-path* repeat among the newly-added top-risk targets.
        if contract in added_top_risk_paths:
            continue
        extra_review.append(ExtraReviewTarget(
            file=contract,
            function="",
            reason=f"top-risk contract: {trc_reason}" if trc_reason else "top-risk contract",
        ))
        added_top_risk_paths.add(contract)

    # ── build result ────────────────────────────────────────────────────
    notes = existing_notes
    if promoted_count:
        addendum = f"Phase 3.2.2 promoted {promoted_count} suspicious to confirmed."
        notes = f"{notes}; {addendum}" if notes else addendum
    skip = jt.skip_note(jresults, "threat-pairing")
    if skip:
        notes = f"{notes}; {skip}" if notes else skip
    js.flush()

    result = Triage(
        confirmedLeads=all_confirmed,
        suspicious=remaining_suspicious,
        dismissed=all_dismissed,
        extraReviewTargets=extra_review,
        notes=notes,
    )

    _log(
        f"result: {len(all_confirmed)} confirmed, "
        f"{len(remaining_suspicious)} suspicious, "
        f"{len(all_dismissed)} dismissed, "
        f"{len(extra_review)} extra targets"
    )

    # ── save summary ────────────────────────────────────────────────────
    summary_lines = _build_summary(
        all_confirmed, remaining_suspicious, all_dismissed,
        extra_review, promoted_count,
    )
    save_raw(output_dir, "phase-3.2.2-summary", "\n".join(summary_lines))

    return result


# ── internal helpers ───────────────────────────────────────────────────────

_EXTRA_TARGET_FIELDS = ("file", "function", "reason")


def _reconstruct_extra_target(e: object) -> ExtraReviewTarget:
    """Rebuild an ``ExtraReviewTarget`` from a dict *or* a bare path string.

    ``extraReviewTargets`` entries in the wild are sometimes plain paths.
    ``ExtraReviewTarget(**e)`` raised on those (and on a dict carrying an
    unknown key), so normalise the shape and keep only known fields. (#2756)
    """
    if isinstance(e, str):
        return ExtraReviewTarget(file=e)
    if isinstance(e, ExtraReviewTarget):
        return e
    if isinstance(e, dict):
        return ExtraReviewTarget(**{
            k: e[k] for k in _EXTRA_TARGET_FIELDS if isinstance(e.get(k), str)
        })
    return ExtraReviewTarget()


def _reconstruct_dismissed(d: dict):
    """Rebuild a DismissedItem from a dict (carry forward)."""
    return DismissedItem(
        detector=d.get("detector", ""),
        file=d.get("file", ""),
        line=d.get("line", 0),
        dismissalReason=d.get("dismissalReason", ""),
        # Carried forward means *all* of it — dropping ``llmReasoning`` here
        # wiped the reasoning 3.2.1 wrote on every round-trip. (#2755)
        llmReasoning=d.get("llmReasoning", ""),
        **jev_row_fields(d),
    )


def _build_summary(
    confirmed: list[ConfirmedLead],
    suspicious: list[SuspiciousItem],
    dismissed: list,
    extra: list[ExtraReviewTarget],
    promoted_count: int,
) -> list[str]:
    lines = [
        "=== Phase 3.2.2: Cross-Referencing ===",
        "",
        f"Confirmed leads: {len(confirmed)}",
        f"  (promoted from suspicious: {promoted_count})",
        f"Suspicious remaining: {len(suspicious)}",
        f"Dismissed (carried forward): {len(dismissed)}",
        f"Extra review targets: {len(extra)}",
        "",
        "--- Confirmed Leads ---",
    ]
    for c in confirmed:
        lines.append(f"  [{c.detector}] {c.file}:{c.line}: {c.reason}")
    lines.append("")
    lines.append("--- Suspicious ---")
    for s in suspicious:
        lines.append(f"  [{s.detector}] {s.file}:{s.line}: {s.reason}")
    lines.append("")
    lines.append("--- Extra Review Targets ---")
    for e in extra:
        lines.append(f"  {e.file}: {e.reason}")
    lines.append("")
    return lines


# ── Post-triage cross-artifact analysis ───────────────────────────────────


def cross_ref_custody_with_triage(value_flow: dict, triage: dict) -> list[dict]:
    """Intersect valueCustody.direct files with confirmed triage leads.

    For each file that directly holds value (per value-flow.json), return
    all confirmed triage findings located in that file.

    Returns a list of::

        {
            "file": str,
            "custodyType": "direct",
            "findings": [{"detector": str, "line": int, "reason": str}, ...]
        }
    """
    # A null ``valueCustody`` / ``direct`` / ``confirmedLeads`` slips past the
    # ``.get(k, default)`` defaults, and ``direct`` entries are sometimes
    # ``{"file": ...}`` dicts rather than paths — coerce every level so a
    # degraded value-flow yields ``[]`` instead of raising. (#1847, #2705)
    custody_raw = (value_flow.get("valueCustody") or {}).get("direct") or []
    custody_files: list[str] = [
        p for p in (_file_entry_path(e) for e in custody_raw) if p
    ]
    confirmed: list[dict] = triage.get("confirmedLeads") or []

    # Build index: file → list[finding]
    file_to_findings: dict[str, list[dict]] = {}
    for lead in confirmed:
        f = lead.get("file") or ""
        if f:
            file_to_findings.setdefault(f, []).append({
                "detector": lead.get("detector", ""),
                "line": lead.get("line", 0),
                "reason": lead.get("reason", ""),
            })

    results: list[dict] = []
    for cfile in custody_files:
        # Normalise: custody paths may omit repo prefix
        matches = [
            f for f in file_to_findings
            if f.endswith(cfile) or cfile.endswith(f)
        ]
        findings: list[dict] = []
        for m in matches:
            findings.extend(file_to_findings[m])
        if findings:
            results.append({
                "file": cfile,
                "custodyType": "direct",
                "findings": findings,
            })

    return results


def find_invariants_threatened_by_triage(
    invariants: dict, triage: dict
) -> list[dict]:
    """Check every invariant (all categories) against confirmed triage leads.

    For each invariant whose related functions overlap with a confirmed
    triage finding (by file or reason text), return the invariant along
    with the threatening findings.

    Returns a list of::

        {
            "invariantId": str, "description": str, "category": str,
            "relatedFunctions": [str],
            "threateningFindings": [{"detector": str, "file": str, "line": int}]
        }
    """
    # Invariants has four buckets — check them all, not just accounting.
    all_invariants: list[dict] = []
    for _bucket in ("accounting", "authorization", "lifecycle", "economic"):
        all_invariants.extend(invariants.get(_bucket) or [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    results: list[dict] = []
    for inv in all_invariants:
        inv_id = inv.get("id", "")
        description = inv.get("description", "")
        category = inv.get("category", "")
        # A JSON `null` `related` defeats the ``.get(k, default)`` default. (#1847)
        related: list[str] = inv.get("related") or []

        threatening: list[dict] = []
        for lead in confirmed:
            # Null file / reason / matchesRiskCluster likewise defeat the
            # defaults and would crash the concatenation / .lower(). (#1847)
            lead_file = (lead.get("file") or "").lower()
            lead_reason = (
                (lead.get("reason") or "") + " " + (lead.get("matchesRiskCluster") or "")
            ).lower()
            for func in related:
                if not func:
                    continue
                # Whole-word match so related fn "mint" does not hit "mintable"
                # (or a file like "Minting.sol"). (#1048)
                if _word_in(func, lead_file) or _word_in(func, lead_reason):
                    threatening.append({
                        "detector": lead.get("detector", ""),
                        "file": lead.get("file", ""),
                        "line": lead.get("line", 0),
                    })
                    break  # one match per lead is sufficient

        if threatening:
            results.append({
                "invariantId": inv_id,
                "description": description,
                "category": category,
                "relatedFunctions": related,
                "threateningFindings": threatening,
            })

    return results


def find_uncovered_risk_clusters(threat_model: dict, triage: dict) -> list[str]:
    """Return risk cluster names that have zero confirmed triage leads.

    These clusters represent audit blind spots — no static tool fired on them.
    """
    clusters: list[dict] = threat_model.get("riskClusters", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    # Collect all cluster names referenced in confirmed leads
    covered: set[str] = set()
    for lead in confirmed:
        rc = lead.get("matchesRiskCluster", "")
        if rc:
            covered.add(rc.strip())

    return [
        cluster.get("name", "")
        for cluster in clusters
        if cluster.get("name", "") and cluster.get("name", "") not in covered
    ]


def score_attack_tree_leaf_coverage(threat_model: dict, triage: dict) -> dict:
    """For each attack tree, count how many leaf nodes have a confirmed finding.

    A leaf node is any node in the tree that has no children.  Matching is
    done by checking whether the leaf's text tokens appear in the aggregate
    confirmed-lead text (reason + detector + matchesRiskCluster).

    Returns::

        {
            "<tree_name>": {
                "totalLeaves": int,
                "covered": int,
                "uncoveredLeaves": [str]
            },
            ...
        }
    """
    attack_trees: list[dict] = threat_model.get("attackTrees", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    # Build a flat string of all confirmed-lead text for fast substring matching
    confirmed_text: str = " ".join(
        " ".join([
            lead.get("reason", ""),
            lead.get("detector", ""),
            lead.get("matchesRiskCluster", ""),
            lead.get("category", ""),
        ]).lower()
        for lead in confirmed
    )

    def _walk_leaves(node: dict) -> list[str]:
        children = node.get("children", [])
        if not children:
            label = node.get("goal", "")
            return [label] if label else []
        leaves: list[str] = []
        for child in children:
            leaves.extend(_walk_leaves(child))
        return leaves

    result: dict = {}
    for tree in attack_trees:
        # Key by the tree's id (fall back to protocolType), consistent with
        # match_attack_tree. The AttackTree model has no "name" field, so an
        # index fallback keeps distinct keys if both are somehow blank.
        tree_id = tree.get("id") or tree.get("protocolType") or f"tree-{len(result)}"
        root = tree.get("root", tree)
        leaves = _walk_leaves(root)

        covered_leaves: list[str] = []
        uncovered_leaves: list[str] = []
        for leaf in leaves:
            # Require ≥2 distinct significant words (> 4 chars) to hit — the same
            # threshold match_attack_tree uses.  A single shared word ("price")
            # is too weak to call an attack path "covered"; counting it as
            # covered would drop a genuine blind spot out of uncoveredLeaves,
            # i.e. a blind-spot detector that hides blind spots. (#1847)
            significant = {w for w in leaf.lower().split() if len(w) > 4}
            hits = sum(1 for w in significant if w in confirmed_text)
            if hits >= 2:
                covered_leaves.append(leaf)
            else:
                uncovered_leaves.append(leaf)

        # Disambiguate duplicate tree ids so a second tree sharing an id doesn't
        # silently overwrite the first. (#1847)
        key = tree_id
        if key in result:
            suffix = 2
            while f"{key}#{suffix}" in result:
                suffix += 1
            key = f"{key}#{suffix}"
        result[key] = {
            "totalLeaves": len(leaves),
            "covered": len(covered_leaves),
            "uncoveredLeaves": uncovered_leaves,
        }

    return result


# Ceiling used to invert the threat-model ``priority`` scale.  That scale is
# "lower = higher priority" (1=critical, 2=high, 3=medium; never above single
# digits — see review_planning._classify_entry_point), so ``_PRIORITY_CEILING -
# priority`` turns it into "higher = more urgent" before the Phase-3 boosts are
# added, matching the ``reverse=True`` sort. (#1847)
_PRIORITY_CEILING = 100


def synthesize_review_priority_queue(
    threat_model: dict,
    triage: dict,
    coverage: dict,
    kex: dict,
) -> list[dict]:
    """Re-score threat-model reviewQueue entries using Phase 3 evidence.

    Boost rules (each fires independently and stacks):

    - +2  entry point file has at least one confirmed lead
    - +1  per additional confirmed lead in that file (capped at +3 total)
    - +2  file appears in zeroCoverage (unknown risk from test blindspot)
    - +1  per high-confidence KEX match whose bugClass keyword appears in the
          entry's reason/access-control text (capped at +2)

    ``basePriority`` is the raw threat-model priority ("lower = higher
    priority"); ``finalPriority`` inverts that scale (``_PRIORITY_CEILING -
    base``) and then adds the boosts, so a higher ``finalPriority`` is more
    urgent — consistent with the ``reverse=True`` sort. (#1847)

    Returns a list sorted by ``finalPriority`` descending::

        {
            "entryPoint": str, "callChain": [str], "accessControl": str,
            "basePriority": int, "finalPriority": int, "boostReasons": [str]
        }
    """
    review_queue: list[dict] = threat_model.get("reviewQueue", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    zero_cov: list[str] = coverage.get("zeroCoverage", [])
    kex_matches: list[dict] = kex.get("matches", [])

    # Index: extension-stripped basename stem → list[confirmed lead].  Keyed on
    # the same stem an entryPoint resolves to, so "Vault.withdraw" reaches leads
    # in "src/Vault.sol". (#1043)  Leads under a mock/test directory are skipped
    # so a mock file sharing a basename with a production contract
    # (mock/Token.sol vs core/Token.sol) can't inflate the production
    # entry-point boost. (#1361)
    file_index: dict[str, list[dict]] = {}
    for lead in confirmed:
        f = lead.get("file", "")
        if f and not _is_mock_or_test_file(f):
            file_index.setdefault(_basename_stem(f), []).append(lead)

    # Dict-shaped ``zeroCoverage`` entries reach here too — normalise before
    # taking the stem, or ``_basename_stem`` raises on the dict. (#2607)
    zero_cov_stems: set[str] = {
        _basename_stem(p) for p in (_file_entry_path(f) for f in zero_cov) if p
    }

    # High-confidence KEX keyword sets
    high_kex: list[set[str]] = []
    for m in kex_matches:
        if m.get("confidence") == "high":
            bc = m.get("bugClass", "")
            kwds = {w.lower() for w in re.split(r"[-\s]+", bc) if len(w) > 3}
            if kwds:
                high_kex.append(kwds)

    results: list[dict] = []
    for entry in review_queue:
        ep = entry.get("entryPoint", "")
        base = entry.get("priority", 0)
        boost: list[str] = []

        # Resolve stem — entryPoint may be "ContractName.function" or file path
        ep_stem = _entry_point_stem(ep)
        ep_leads = file_index.get(ep_stem, [])

        # Confirmed lead boost
        if ep_leads:
            boost.append(f"+2 confirmed lead in entry-point file ({len(ep_leads)} finding(s))")
            # +1 per additional confirmed lead, capped at +3 (per docstring). The
            # old cap of +1 left heavily-flagged entry points under-differentiated. (#1847)
            lead_bonus = min(len(ep_leads) - 1, 3)
            if lead_bonus:
                boost.append(f"+{lead_bonus} additional confirmed lead(s)")
        else:
            lead_bonus = 0

        # Coverage blindspot boost
        cov_bonus = 0
        if ep_stem in zero_cov_stems:
            cov_bonus = 2
            boost.append("+2 zero-coverage blindspot")

        # KEX overlap boost
        ac_text = (
            entry.get("accessControl", "") + " " +
            " ".join(entry.get("stateVarsReadWritten", []))
        ).lower()
        kex_bonus = 0
        for kwds in high_kex:
            if any(kw in ac_text for kw in kwds):
                kex_bonus += 1
                if kex_bonus >= 2:
                    break
        if kex_bonus:
            boost.append(f"+{kex_bonus} high-confidence KEX pattern overlap")

        total_boost = (2 if ep_leads else 0) + lead_bonus + cov_bonus + kex_bonus
        results.append({
            "entryPoint": ep,
            "callChain": entry.get("callChain", []),
            "accessControl": entry.get("accessControl", ""),
            "basePriority": base,
            # Invert the "lower = higher priority" base scale before adding the
            # boosts — otherwise a critical entry (priority=1, no evidence) got
            # finalPriority=1 and sank to the bottom under reverse=True, while a
            # medium entry (priority=3) with a couple boosts rose to the top. (#1847)
            "finalPriority": (_PRIORITY_CEILING - base) + total_boost,
            "boostReasons": boost,
        })

    results.sort(key=lambda e: e["finalPriority"], reverse=True)
    return results


def find_unvalidated_hypotheses(
    threat_model: dict,
    triage: dict,
) -> list[dict]:
    """Return hypotheses whose risk cluster has no triage coverage at all.

    A hypothesis is considered *unvalidated* when neither ``confirmedLeads``
    nor ``dismissed`` items reference its ``riskCluster``.  These are audit
    dead zones — nothing fired on them; they need explicit Phase 4/5 coverage.

    Returns a list of::

        {"hypothesis": str, "riskCluster": str, "testStrategy": str}
    """
    hypotheses: list[dict] = threat_model.get("hypotheses", [])
    # Null confirmedLeads / dismissed (and their null string fields below)
    # defeat the ``.get(k, default)`` defaults — coerce each shape. (#1847)
    confirmed: list[dict] = triage.get("confirmedLeads") or []
    dismissed: list[dict] = triage.get("dismissed") or []

    # Collect all cluster names that have any triage coverage
    covered_clusters: set[str] = set()
    for lead in confirmed:
        rc = (lead.get("matchesRiskCluster") or "").strip()
        if rc:
            covered_clusters.add(rc.lower())
    for item in dismissed:
        rc = (item.get("dismissalReason") or "").strip().lower()
        # Dismissed items don't carry matchesRiskCluster; test against reason text
        if rc:
            covered_clusters.add(rc[:40])  # partial key to allow fuzzy hit below

    results: list[dict] = []
    for hypo in hypotheses:
        # A JSON-null ``riskCluster`` defeats the ``.get(k, default)`` default
        # exactly as the confirmedLeads/dismissed nulls above do — the #1847
        # coercion stopped one line short of it. (#2758)
        cluster = (hypo.get("riskCluster") or "").strip()
        cluster_lower = cluster.lower()
        # Consider validated if cluster name appears anywhere in covered text
        if cluster_lower and cluster_lower not in covered_clusters:
            # Secondary: check if significant words appear in covered clusters
            words = {w for w in cluster_lower.split() if len(w) > 4}
            if not any(
                any(w in covered for w in words)
                for covered in covered_clusters
            ):
                results.append({
                    "hypothesis": hypo.get("hypothesis", ""),
                    "riskCluster": cluster,
                    "testStrategy": hypo.get("testStrategy", ""),
                })

    return results


def correlate_spec_drift_with_triage(
    threat_model: dict,
    triage: dict,
) -> list[dict]:
    """Match spec drift findings against confirmed triage leads.

    A spec drift entry is *confirmed* when at least one confirmed lead's
    file, reason, or detector text overlaps with the drift's expected/actual
    text.  This surfaces inconsistencies that have a concrete exploit path.

    Returns a list enriched with ``matchingFindings``::

        {
            "layer": str, "expected": str, "actual": str, "severity": str,
            "confirmed": bool,
            "matchingFindings": [{"detector": str, "file": str, "line": int}]
        }
    """
    drift_findings: list[dict] = threat_model.get("specDriftFindings", [])
    confirmed: list[dict] = triage.get("confirmedLeads", [])

    results: list[dict] = []
    for drift in drift_findings:
        expected = drift.get("expected", "").lower()
        actual = drift.get("actual", "").lower()
        drift_tokens = {
            w for w in (expected + " " + actual).split()
            if len(w) > 4
        }

        matching: list[dict] = []
        for lead in confirmed:
            lead_text = " ".join([
                lead.get("file", ""),
                lead.get("reason", ""),
                lead.get("detector", ""),
                lead.get("matchesRiskCluster", ""),
            ]).lower()
            if drift_tokens and any(t in lead_text for t in drift_tokens):
                matching.append({
                    "detector": lead.get("detector", ""),
                    "file": lead.get("file", ""),
                    "line": lead.get("line", 0),
                })

        results.append({
            "layer": drift.get("layer", ""),
            "expected": drift.get("expected", ""),
            "actual": drift.get("actual", ""),
            "severity": drift.get("severity", ""),
            "confirmed": bool(matching),
            "matchingFindings": matching,
        })

    # Sort: confirmed-with-matches first, then by severity
    _SEV = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    results.sort(key=lambda e: (not e["confirmed"], _SEV.get(e["severity"], 9)))
    return results


def build_audit_synopsis(
    threat_model: dict,
    invariants: dict,
    triage: dict,
    coverage: dict,
    kex: dict,
) -> dict:
    """Top-level briefing dict aggregating all Phase 2/3 signal.

    Intended as the single structure passed to Phase 4/8 to orient the
    auditor before manual review and report writing.

    Returns::

        {
            "confirmedCount": int,
            "suspiciousCount": int,
            "dismissedCount": int,
            "clusterCoverage": {"<cluster_name>": bool, ...},
            "clusterCoverageRate": float,       # 0.0–1.0
            "hypothesisValidationRate": float,  # fraction with triage evidence
            "invariantsThreatened": int,
            "topPriorityEntries": [...],         # top-5 from synthesize_review_priority_queue
            "highConfKexMatches": [...],         # exploit name + lossUsd
            "blindSpotClusters": [str],          # find_uncovered_risk_clusters
            "unvalidatedHypotheses": int,
            "specDriftConfirmed": int,
        }
    """
    confirmed: list[dict] = triage.get("confirmedLeads", [])
    suspicious: list[dict] = triage.get("suspicious", [])
    # Null dismissed / dismissedItems defeat the ``.get(k, default)`` default and
    # would crash the concatenation, so coerce each to a list. (#1847)
    dismissed: list[dict] = (triage.get("dismissed") or []) + (triage.get("dismissedItems") or [])

    # Cluster coverage
    clusters: list[dict] = threat_model.get("riskClusters", [])
    # ``or ""`` — a null ``matchesRiskCluster`` slips past ``.get(k, default)``
    # and raises on ``.strip()``. (#2758)
    covered_cluster_names: set[str] = {
        (lead.get("matchesRiskCluster") or "").strip()
        for lead in confirmed
        if (lead.get("matchesRiskCluster") or "").strip()
    }
    cluster_coverage: dict[str, bool] = {
        c.get("name", ""): c.get("name", "") in covered_cluster_names
        for c in clusters
        if c.get("name", "")
    }
    total_clusters = len(cluster_coverage)
    covered_count = sum(1 for v in cluster_coverage.values() if v)
    coverage_rate = covered_count / total_clusters if total_clusters else 0.0

    # Hypothesis validation rate
    hypotheses: list[dict] = threat_model.get("hypotheses", [])
    unvalidated = find_unvalidated_hypotheses(threat_model, triage)
    validated_count = len(hypotheses) - len(unvalidated)
    hypo_rate = validated_count / len(hypotheses) if hypotheses else 0.0

    # Invariants threatened
    threatened = find_invariants_threatened_by_triage(invariants, triage)

    # Top priority entry points (top 5)
    priority_queue = synthesize_review_priority_queue(threat_model, triage, coverage, kex)
    top5 = priority_queue[:5]

    # High-confidence KEX matches
    kex_matches: list[dict] = kex.get("matches", [])
    high_kex = [
        {"exploitName": m.get("exploitName", ""), "lossUsd": m.get("lossUsd", ""), "bugClass": m.get("bugClass", "")}
        for m in kex_matches
        if m.get("confidence") == "high"
    ]

    # Blind spot clusters
    blind_spots = find_uncovered_risk_clusters(threat_model, triage)

    # Spec drift confirmed count
    drift_results = correlate_spec_drift_with_triage(threat_model, triage)
    spec_drift_confirmed = sum(1 for d in drift_results if d["confirmed"])

    return {
        "confirmedCount": len(confirmed),
        "suspiciousCount": len(suspicious),
        "dismissedCount": len(dismissed),
        "clusterCoverage": cluster_coverage,
        "clusterCoverageRate": round(coverage_rate, 3),
        "hypothesisValidationRate": round(hypo_rate, 3),
        "invariantsThreatened": len(threatened),
        "topPriorityEntries": top5,
        "highConfKexMatches": high_kex,
        "blindSpotClusters": blind_spots,
        "unvalidatedHypotheses": len(unvalidated),
        "specDriftConfirmed": spec_drift_confirmed,
    }


# ── typed-model (Jev) synthesis rankers (3.16) ─────────────────────────────
#
# `find_invariants_threatened_by_triage` and `score_attack_tree_leaf_coverage`
# decide "does this lead threaten / cover that item" by a whole-word or
# any-two-words test, and `synthesize_review_priority_queue` orders entries
# by an integer boost stack. With TYPESAFE_API_KEY set, each (invariant, lead)
# and (leaf, lead) pairing is asked over the lead's code, all pairs for a file
# in one request, and each queue entry gets a Score from its leads' 3.8
# probabilities and 3.10 pairings. The heuristic values stay beside them.

#: Rungs of the queue Score and how far one rung moves ``finalPriority``: the
#: whole Score spans the same range the boost stack could add (+9). Provisional
#: until the rank of labelled bugs in the queue is measured on bugbench.
QUEUE_SCORE_LEVELS = ["minimal", "low", "moderate", "high", "critical"]
QUEUE_SCORE_STEP = 2
#: Candidate items per request, heuristic matches first.
_MAX_SYNTH_ITEMS = 40


def _all_invariants(invariants: dict) -> list[dict]:
    out: list[dict] = []
    for bucket in ("accounting", "authorization", "lifecycle", "economic"):
        out.extend(i for i in (invariants.get(bucket) or []) if isinstance(i, dict))
    return out


def _all_leaves(threat_model: dict) -> list[tuple[str, str]]:
    """(tree key, leaf goal) for every childless node, keyed as the scorer keys."""
    out: list[tuple[str, str]] = []
    seen: dict[str, int] = {}
    for n, tree in enumerate(threat_model.get("attackTrees") or []):
        if not isinstance(tree, dict):
            continue
        tid = tree.get("id") or tree.get("protocolType") or f"tree-{n}"
        if tid in seen:
            seen[tid] += 1
            tid = f"{tid}#{seen[tid]}"
        else:
            seen[tid] = 1
        for leaf in _collect_leaves(tree.get("root", tree)):
            if leaf.get("goal"):
                out.append((tid, str(leaf["goal"])))
    return out


def jev_synthesis(
    js, repo: Path | None, triage: dict, threat_model: dict, invariants: dict,
    threatened: list[dict], leaf_coverage: dict, queue: list[dict],
) -> tuple[list[dict], dict, list[dict], list]:
    """The three rankers with model answers where they exist. The shell.

    Returns ``(threatened, leaf_coverage, queue, results)``; each is the input
    unchanged when the model is off or answered nothing about it.
    """
    from audit_core.jev import Noul, Score
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    if js is None or not js.enabled:
        return threatened, leaf_coverage, queue, []
    leads = [c for c in (triage.get("confirmedLeads") or []) if isinstance(c, dict)]
    invs = _all_invariants(invariants)[:_MAX_SYNTH_ITEMS]
    leaves = _all_leaves(threat_model)[:_MAX_SYNTH_ITEMS]
    heur_inv = {(t.get("invariantId"), (f.get("file"), f.get("line"), f.get("detector")))
                for t in threatened for f in t.get("threateningFindings") or []}

    by_file: dict[str, list[dict]] = {}
    for lead in leads:
        if lead.get("file"):
            by_file.setdefault(str(lead["file"]), []).append(lead)
    groups, meta = [], []
    for file, ls in sorted(by_file.items()):
        ls = sorted(ls, key=lambda d: (int(d.get("line") or 0), str(d.get("detector") or "")))
        fid = {id(d): f"F{n + 1}" for n, d in enumerate(ls)}
        pairs = []
        for d in ls:
            key = (d.get("file"), d.get("line"), d.get("detector"))
            for k, inv in enumerate(invs):
                pairs.append(((inv.get("id"), key) not in heur_inv, "inv", k, d))
            for k, _leaf in enumerate(leaves):
                pairs.append((True, "leaf", k, d))
        pairs.sort(key=lambda p: p[0])  # heuristic matches first
        pairs = pairs[: jt.MAX_PAIRS_PER_FILE]
        qs: dict = {}
        for _, kind, k, d in pairs:
            name = f"{fid[id(d)]}.{kind}{k}"
            if kind == "inv":
                qs[name] = Noul(f"Does finding {fid[id(d)]} evidence a threat to invariant I{k}?")
            else:
                qs[name] = Noul(f"Does finding {fid[id(d)]} realise attack-tree leaf L{k}, "
                                f"so the leaf is covered by a concrete lead?")
        state = jt.file_state(repo, file, [
            jt.finding_view(repo, d, fid[id(d)]) for d in ls], extra={
            "invariants": {f"I{k}": str(i.get("description") or "")[:300]
                           for k, i in enumerate(invs)},
            "attackTreeLeaves": {f"L{k}": g[:300] for k, (_t, g) in enumerate(leaves)},
        })
        if qs:
            groups.append((state, qs, f"{jt.P3_DIR}/phase3-synthesis.json#pairs[{jt.rel_path(repo, file)}]"))
            meta.append((pairs, fid))
    results = jt.ask_file_groups(js, groups)

    inv_hits: dict[int, list[dict]] = {}
    leaf_hits: dict[int, list[dict]] = {}
    answered_inv: set[int] = set()
    answered_leaf: set[int] = set()
    for res, (pairs, fid) in zip(results, meta):
        if not res.ok:
            continue
        for _, kind, k, d in pairs:
            ans = res.get(f"{fid[id(d)]}.{kind}{k}")
            if ans is None:
                continue
            (answered_inv if kind == "inv" else answered_leaf).add(k)
            if ans.holds(jt.INVARIANT_PAIR_THRESHOLD if kind == "inv" else jt.LEAF_PAIR_THRESHOLD):
                (inv_hits if kind == "inv" else leaf_hits).setdefault(k, []).append({
                    "detector": d.get("detector", ""), "file": d.get("file", ""),
                    "line": d.get("line", 0), **jt.prov(ans)})

    # Invariants: an answered invariant's threat list is the model's; the
    # token test's list stays beside it.
    heur_by_id = {t.get("invariantId"): t for t in threatened}
    new_threatened: list[dict] = []
    for k, inv in enumerate(invs):
        h = heur_by_id.get(inv.get("id", ""))
        if k not in answered_inv:
            if h is not None:
                new_threatened.append(h)
            continue
        if not inv_hits.get(k) and h is None:
            continue
        new_threatened.append({
            "invariantId": inv.get("id", ""), "description": inv.get("description", ""),
            "category": inv.get("category", ""), "relatedFunctions": inv.get("related") or [],
            "threateningFindings": inv_hits.get(k, []),
            "heuristicValue": (h or {}).get("threateningFindings", []),
        })
    asked_ids = {invs[k].get("id", "") for k in answered_inv}
    new_threatened += [t for t in threatened
                       if t.get("invariantId") not in asked_ids and t not in new_threatened]
    new_threatened = [t for t in new_threatened if t.get("threateningFindings")
                      or t.get("heuristicValue")]

    # Leaves: an answered leaf is covered when any lead realises it.
    new_cov = {k: dict(v) for k, v in leaf_coverage.items()}
    for k, (tid, goal) in enumerate(leaves):
        if k not in answered_leaf or tid not in new_cov:
            continue
        row = new_cov[tid]
        row.setdefault("heuristicValue", {kk: vv for kk, vv in leaf_coverage[tid].items()})
        unc = list(row.get("uncoveredLeaves") or [])
        covered = bool(leaf_hits.get(k))
        if covered and goal in unc:
            unc.remove(goal)
        elif not covered and goal not in unc:
            unc.append(goal)
        row["uncoveredLeaves"] = unc
        row["covered"] = int(row.get("totalLeaves") or 0) - len(unc)
        if covered:
            row.setdefault("jevCoveredBy", {})[goal] = leaf_hits[k]

    # Queue: one Score per entry from its leads and their answers.
    score_q = Score("How urgently should a reviewer open this entry point, given the "
                    "static-analysis leads in its file and how likely each is a real bug?",
                    QUEUE_SCORE_LEVELS)
    items = []
    for e in queue:
        stem = _entry_point_stem(str(e.get("entryPoint", "")))
        e_leads = [{k: d.get(k) for k in ("detector", "file", "line", "severity",
                                           "jevProbability", "matchesRiskCluster")}
                   | {"threat": (d.get("jevSignals") or {}).get("threat", [])}
                   for d in leads if _basename_stem(str(d.get("file", ""))) == stem]
        items.append(({"entry": {k: e.get(k) for k in ("entryPoint", "accessControl",
                                                       "basePriority", "callChain")},
                       "leads": e_leads}, {"priority": score_q}))
    qres = js.ask_many(items, consumers=[
        f"{jt.P3_DIR}/phase3-synthesis.json#reviewPriorityQueue[{e.get('entryPoint', '')}]"
        for e in queue]) if items else []
    new_queue = []
    for e, res in zip(queue, qres):
        ans = res.get("priority") if res.ok else None
        if ans is None:
            new_queue.append(e)
            continue
        base = e.get("basePriority", 0) or 0
        new_queue.append({**e, "heuristicValue": e["finalPriority"],
                          "finalPriority": (_PRIORITY_CEILING - base) + QUEUE_SCORE_STEP * ans.level(),
                          **jt.prov(ans, level=QUEUE_SCORE_LEVELS[ans.level()])})
    new_queue.sort(key=lambda x: x["finalPriority"], reverse=True)
    return new_threatened, new_cov, new_queue, [*results, *qres]
