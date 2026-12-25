"""Gate G3 Stratified Soufflé 2.5 Datalog Archetype Matcher (`LT-01`..`LT-06`) (``MEV-105``).

Evaluates ``pack-longtail-mev-v1.dl`` over ``basanos.facts-v1`` using the repo's
stratified semi-naive Datalog engine (:mod:`audit_core.logic.datalog`) AND integrates
:func:`audit_core.agent_tools.cpg_lens.guard_chain_inspect` across Solidity modifier
inheritance chains so keeper-disguised cranks (``SAB-MEV-03``) are rejected cleanly.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from audit_core.agent_tools.cpg_lens import guard_chain_inspect
from audit_core.facts.schema import FactBundle
from audit_core.logic.datalog import Datalog, Model

RULES_PATH = Path(__file__).resolve().parent / "pack-longtail-mev-v1.dl"

ARCHETYPE_TITLES: dict[str, str] = {
    "LT-01": "Modified Fork Curve / Hook Drift",
    "LT-02": "Permissionless State Crank & Skim",
    "LT-03": "Dutch / Decay Liquidation & Bad-Debt Cliff",
    "LT-04": "Oracle Lag & OEV Boundary",
    "LT-05": "Exotic Token x Standard Wrapper",
    "LT-06": "Cross-Venue Fragmented Multi-Hop",
}

_CONTRACT_INHERIT_RE = re.compile(
    r"\b(?:abstract\s+contract|contract)\s+(\w+)(?:\s+is\s+([^{]+))?\s*\{",
    re.MULTILINE,
)
_MODIFIER_DEF_RE = re.compile(
    r"\bmodifier\s+(\w+)\s*(?:\([^)]*\))?\s*\{",
    re.MULTILINE,
)
_AUTHZ_HELPER_NAME_RE = re.compile(
    r"(?:^_?(?:check|require|assert|verify|enforce|only)(?:Keeper|Owner|Admin|Role|Auth|Guardian|Gov|Operator|Caller|Whitelist|Authorized)"
    r"|onlyKeeper|onlyOwner|onlyRole|onlyAdmin|onlyGuardian|hasRole)",
    re.IGNORECASE,
)
_AUTHZ_BODY_RE = re.compile(
    r"msg\.sender|tx\.origin|hasRole\s*\(|_checkRole\s*\(|_checkOwner\s*\(|_checkKeeper\s*\(|ECDSA\.recover",
)
_TOKEN_OUTFLOW_RE = re.compile(
    r"\b(?:transfer|safeTransfer|transferFrom|safeTransferFrom|mint|call\s*\{value:)\b"
)
_ACCRUED_DELTA_RE = re.compile(
    r"(?:accrued|pending|untracked|reward|harvest|skim|sync|rebase|distribute|epoch|balanceOf|lastUpdate|block\.timestamp)",
    re.IGNORECASE,
)
_DECAY_DISCOUNT_RE = re.compile(
    r"(?:decay|discount|dutch|auction|elapsed|block\.timestamp|linearDecay|expDecay|_computeDecayPrice)",
    re.IGNORECASE,
)
_COLLATERAL_SEIZE_RE = re.compile(
    r"\b(?:seize\w*|collateral\w*|liquidat\w*|settleEpochAuction|repayDebt)\b",
    re.IGNORECASE,
)
_HEALTH_GATE_RE = re.compile(
    r"\b(?:healthFactor|isHealthy|isLiquidatable|ltv|lltv|underwater|require\s*\([^;]*(?:health|debt|collateral|margin|epoch))",
    re.IGNORECASE,
)
_ORACLE_READ_RE = re.compile(
    r"\b(?:latestRoundData|getPrice|consult|twap|priceFeed|oracle|getRoundData|latestAnswer|pyth|redstone)\b",
    re.IGNORECASE,
)
_MINT_OR_LIQ_RE = re.compile(
    r"\b(?:mint\w*|redeem\w*|liquidat\w*|borrow\w*|swap\w*|settle\w*)\b",
    re.IGNORECASE,
)


def load_souffle_rules_raw() -> str:
    """Return the intact Soufflé 2.5 ``pack-longtail-mev-v1.dl`` ruleset."""
    return RULES_PATH.read_text(encoding="utf-8")


def _strip_souffle_directives(program: str) -> str:
    """Strip Soufflé ``.decl`` / ``.input`` / ``.output`` directives for ``audit_core.logic.datalog``."""
    kept: list[str] = []
    for line in program.splitlines():
        s = line.lstrip()
        if s.startswith((".decl ", ".input ", ".output ")):
            continue
        kept.append(line)
    return "\n".join(kept)


def _find_matching_brace(text: str, open_pos: int) -> int:
    depth = 0
    in_str: str | None = None
    i = open_pos
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl < 0 else nl + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return n - 1


def _collect_inheritance_and_modifiers(
    sources: Mapping[str, str],
) -> tuple[dict[str, list[str]], dict[str, dict[str, str]]]:
    """Parse contract inheritance graph and modifier bodies across all Solidity files."""
    inheritance: dict[str, list[str]] = {}
    modifiers_by_contract: dict[str, dict[str, str]] = {}

    for _rel, text in sources.items():
        for cm in _CONTRACT_INHERIT_RE.finditer(text):
            cname = cm.group(1)
            raw_bases = cm.group(2) or ""
            bases = [
                b.strip().split("(", 1)[0].strip()
                for b in raw_bases.split(",")
                if b.strip()
            ]
            inheritance.setdefault(cname, []).extend(bases)

            open_b = cm.end() - 1
            close_b = _find_matching_brace(text, open_b)
            cbody = text[open_b + 1 : close_b]
            mod_map = modifiers_by_contract.setdefault(cname, {})
            for mm in _MODIFIER_DEF_RE.finditer(cbody):
                mname = mm.group(1)
                m_open = mm.end() - 1
                m_close = _find_matching_brace(cbody, m_open)
                mod_map[mname] = cbody[m_open + 1 : m_close]

    return inheritance, modifiers_by_contract


def _ancestors(contract: str, inheritance: Mapping[str, list[str]]) -> list[str]:
    visited: list[str] = []
    stack = list(reversed(inheritance.get(contract, [])))
    seen: set[str] = {contract}
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        visited.append(cur)
        for parent in reversed(inheritance.get(cur, [])):
            if parent not in seen:
                stack.append(parent)
    return visited


def _read_symbol_body(sym: Mapping[str, Any], sources: Mapping[str, str]) -> str:
    text = sources.get(sym["file"], "")
    if not text:
        return ""
    lines = text.splitlines()
    lo = max(0, int(sym["line_start"]) - 1)
    hi = min(len(lines), max(int(sym["line_end"]), int(sym["line_start"])))
    return "\n".join(lines[lo:hi])


def _load_repo_sources(repo: Path | None, bundle: FactBundle) -> dict[str, str]:
    sources: dict[str, str] = {}
    if repo is None:
        return sources
    repo = Path(repo)
    files = {s["file"] for s in bundle.rows("symbols") if s.get("file")}
    for rel in sorted(files):
        p = repo / rel
        if p.is_file():
            try:
                sources[rel] = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return sources


@dataclass(frozen=True, slots=True)
class ArchetypeMatch:
    """One derived long-tail archetype match from ``pack-longtail-mev-v1.dl``."""

    archetype: str
    title: str
    target_id: str
    symbol_name: str
    proof_tree: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "archetype": self.archetype,
            "title": self.title,
            "target_id": self.target_id,
            "symbol_name": self.symbol_name,
            "proof_tree": self.proof_tree,
        }


@dataclass(frozen=True, slots=True)
class GuardChainRejection:
    """Audit record for a candidate rejected by inherited/direct guard chains (``SAB-MEV-03``)."""

    symbol_id: str
    symbol_name: str
    guards: tuple[str, ...]
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "symbol_id": self.symbol_id,
            "symbol_name": self.symbol_name,
            "guards": list(self.guards),
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class ArchetypeEvaluationResult:
    """Complete Gate G3 Soufflé Datalog evaluation result."""

    matches: tuple[ArchetypeMatch, ...]
    rejected_guarded_cranks: tuple[GuardChainRejection, ...]
    no_authz_symbols: tuple[str, ...]
    guarded_symbols: tuple[str, ...]
    datalog_model: Model

    def has_archetype(self, archetype: str, *, symbol_substring: str = "") -> bool:
        for m in self.matches:
            if m.archetype == archetype and (
                not symbol_substring or symbol_substring in m.target_id or symbol_substring == m.symbol_name
            ):
                return True
        return False


def evaluate_longtail_archetypes(
    bundle: FactBundle,
    *,
    repo: Path | None = None,
    sources_override: Mapping[str, str] | None = None,
    modified_functions: Sequence[str] = (),
    oracle_lag_feeds: Sequence[str] = (),
    token_quirks: Sequence[tuple[str, str, str, bool]] = (),
    csr_cycles: Sequence[Mapping[str, Any]] = (),
) -> ArchetypeEvaluationResult:
    """Evaluate ``pack-longtail-mev-v1.dl`` over ``basanos.facts-v1`` with full modifier inheritance.

    Parameters
    ----------
    bundle:
        ``basanos.facts-v1`` :class:`FactBundle` extracted from the target contract(s).
    repo:
        Optional repository root for reading Solidity source files & modifier inheritance.
    sources_override:
        Optional ``{rel_path: source_text}`` mapping (useful in unit tests without disk I/O).
    modified_functions:
        Function names flagged by Gate G2 ``fork-delta`` as modified in value-bearing paths.
    oracle_lag_feeds:
        Oracle identifiers known to have heartbeat >= 1h or deviation >= 0.5%.
    token_quirks:
        Sequence of ``(token_name, quirk_kind, pool_name, has_cached_balance_accounting)``.
    csr_cycles:
        Sequence of ``CHORAVP1`` CSR cycle dicts with keys
        ``cycle_id``, ``v_start``, ``v_end``, ``min_edge_liquidity_ok``,
        ``distinct_protocol_families_ok``.
    """
    sources = dict(_load_repo_sources(repo, bundle))
    if sources_override:
        sources.update(sources_override)

    inheritance, modifiers_by_contract = _collect_inheritance_and_modifiers(sources)
    mod_fn_set = set(modified_functions)

    engine = Datalog()
    engine.add_rules(_strip_souffle_directives(load_souffle_rules_raw()))

    symbols = bundle.rows("symbols")
    sym_by_id = {s["symbol_id"]: s for s in symbols}
    entrypoints = bundle.rows("entrypoints")
    ep_sym_ids = {ep["symbol_id"] for ep in entrypoints}
    mutations = bundle.rows("state_mutations")
    sinks = bundle.rows("external_sinks")
    call_edges = bundle.rows("call_edges")

    muts_by_sym: dict[str, list[dict[str, Any]]] = {}
    for m in mutations:
        muts_by_sym.setdefault(m["symbol_id"], []).append(m)

    sinks_by_sym: dict[str, list[dict[str, Any]]] = {}
    for sk in sinks:
        sinks_by_sym.setdefault(sk["symbol_id"], []).append(sk)

    # Record call edges and authz helper functions in Datalog
    for ce in call_edges:
        caller = ce["caller_symbol_id"]
        callee = ce["callee_symbol_id"]
        callee_name = ce["callee_name"]
        if caller and callee:
            engine.add_fact("call_edge", (caller, callee))
        if callee and _AUTHZ_HELPER_NAME_RE.search(callee_name):
            engine.add_fact("authz_helper_fn", (callee,))
        elif caller and callee_name and _AUTHZ_HELPER_NAME_RE.search(callee_name):
            engine.add_fact("transitive_authz_helper", (caller, callee_name))

    # Inspect every symbol for authz helper behavior (msg.sender / _checkKeeper / etc.)
    for sym in symbols:
        sid = sym["symbol_id"]
        body = _read_symbol_body(sym, sources)
        if sym["kind"] == "function" and (
            _AUTHZ_HELPER_NAME_RE.search(sym["name"])
            or (_AUTHZ_BODY_RE.search(body) and sym["visibility"] in ("internal", "private"))
        ):
            engine.add_fact("authz_helper_fn", (sid,))

    guard_details: dict[str, list[str]] = {}

    # Inspect every external/public callable function with guard_chain_inspect + inheritance
    for sym in symbols:
        if sym["kind"] != "function":
            continue
        sid = sym["symbol_id"]
        fname = sym["name"]
        is_ext = sym["visibility"] in ("external", "public") or sid in ep_sym_ids
        if not is_ext:
            continue

        engine.add_fact("external_callable", (sid,))
        body = _read_symbol_body(sym, sources)
        qname = sym["qualified_name"]
        contract_name = qname.split(".", 1)[0] if "." in qname else ""

        # 1. Basanos guard_chain_inspect integration
        gci = guard_chain_inspect(bundle, symbol=sid, repo=repo)
        for guard in gci["guardChain"]:
            pk = guard.get("predicateKind", "")
            enforcer = guard.get("enforcer", "")
            expr = guard.get("expression", "")
            if pk == "msg_sender_check":
                engine.add_fact("direct_authz_guard", (sid,))
                guard_details.setdefault(sid, []).append(f"msg_sender_check:{enforcer}")
            elif pk == "solidity_modifier":
                mod_name = enforcer.split(".", 1)[-1].strip()
                # Check if modifier is authz-related or defined in contract / ancestor chain
                mod_body = modifiers_by_contract.get(contract_name, {}).get(mod_name, "")
                inherited_from = ""
                if not mod_body and contract_name:
                    for anc in _ancestors(contract_name, inheritance):
                        if mod_name in modifiers_by_contract.get(anc, {}):
                            mod_body = modifiers_by_contract[anc][mod_name]
                            inherited_from = anc
                            break
                is_auth_mod = (
                    bool(_AUTHZ_HELPER_NAME_RE.search(mod_name))
                    or bool(_AUTHZ_BODY_RE.search(mod_body))
                    or bool(_AUTHZ_HELPER_NAME_RE.search(mod_body))
                    or bool(_AUTHZ_HELPER_NAME_RE.search(expr))
                )
                if is_auth_mod:
                    if inherited_from:
                        engine.add_fact("inherited_modifier_guard", (sid,))
                        guard_details.setdefault(sid, []).append(
                            f"inherited_modifier:{inherited_from}.{mod_name}"
                        )
                    else:
                        engine.add_fact("direct_authz_guard", (sid,))
                        guard_details.setdefault(sid, []).append(f"modifier:{enforcer}")

        # 2. Check for modifiers declared in signature that evm_extractor may have missed on inherited bases
        sig_text = sym.get("signature", "")
        if contract_name:
            ancs = [contract_name, *_ancestors(contract_name, inheritance)]
            for anc in ancs:
                for mname, mbody in modifiers_by_contract.get(anc, {}).items():
                    if re.search(rf"\b{re.escape(mname)}\b", sig_text):
                        if _AUTHZ_HELPER_NAME_RE.search(mname) or _AUTHZ_BODY_RE.search(mbody) or _AUTHZ_HELPER_NAME_RE.search(mbody):
                            pred = "inherited_modifier_guard" if anc != contract_name else "direct_authz_guard"
                            engine.add_fact(pred, (sid,))
                            tag = f"{'inherited_' if anc != contract_name else ''}modifier:{anc}.{mname}"
                            if tag not in guard_details.get(sid, []):
                                guard_details.setdefault(sid, []).append(tag)

        # 3. Direct body msg.sender or _checkKeeper() call
        if _AUTHZ_BODY_RE.search(body):
            engine.add_fact("direct_authz_guard", (sid,))
            guard_details.setdefault(sid, []).append(f"inline_authz:{qname}")

        # 4. Structural archetype predicates (LT-01..LT-05)
        if fname in mod_fn_set or sid in mod_fn_set or qname in mod_fn_set:
            engine.add_fact("fork_delta_modified", (sid,))

        sym_muts = muts_by_sym.get(sid, [])
        writes_reserve_or_fee = any(
            re.search(r"reserve|fee|rate|price|amp|tick|index|reward|supply|balance", m["target_resource"], re.IGNORECASE)
            for m in sym_muts
        ) or bool(re.search(r"\b(?:reserve\w*|fee\w*|amp\w*|kLast)\s*[+\-*/]?=", body))
        if writes_reserve_or_fee:
            engine.add_fact("writes_reserve_or_fee", (sid,))

        has_outflow = bool(sinks_by_sym.get(sid)) or bool(_TOKEN_OUTFLOW_RE.search(body))
        if has_outflow:
            engine.add_fact("token_outflow_on_call", (sid,))

        if _ACCRUED_DELTA_RE.search(f"{fname} {body}"):
            engine.add_fact("depends_on_accrued_delta", (sid,))

        if _DECAY_DISCOUNT_RE.search(f"{fname} {body}"):
            engine.add_fact("time_monotonic_discount", (sid,))
        if _COLLATERAL_SEIZE_RE.search(f"{fname} {body}"):
            engine.add_fact("collateral_seize", (sid,))
        if _HEALTH_GATE_RE.search(body):
            engine.add_fact("health_check_gate", (sid,))

        if _ORACLE_READ_RE.search(body):
            engine.add_fact("reads_external_oracle", (sid,))
            for feed in oracle_lag_feeds or ("default_lag_oracle",):
                if feed in body or feed == "default_lag_oracle" or feed in oracle_lag_feeds:
                    engine.add_fact("oracle_used_by", (sid, feed))
        if _MINT_OR_LIQ_RE.search(f"{fname} {body}"):
            engine.add_fact("mint_or_liquidate", (sid,))

        if contract_name:
            engine.add_fact("pool_entry", (contract_name, sid))

    # Populate oracle lag facts (LT-04)
    for feed in oracle_lag_feeds:
        engine.add_fact("price_lag_window", (feed,))

    # Populate exotic token quirk facts (LT-05)
    for tok, quirk_kind, pool_name, cached_acct in token_quirks:
        engine.add_fact("token_quirk", (tok, quirk_kind))
        engine.add_fact("held_by_standard_adapter", (pool_name, tok))
        if cached_acct:
            engine.add_fact("cached_balance_accounting", (pool_name,))

    # Populate CHORAVP1 CSR cycle facts (LT-06)
    for cyc in csr_cycles:
        cid = str(cyc["cycle_id"])
        v1 = str(cyc.get("v_start") or "v0")
        vk = str(cyc.get("v_end") or "vk")
        engine.add_fact("chora_csr_cycle", (cid, v1, vk))
        if cyc.get("min_edge_liquidity_ok", False):
            engine.add_fact("min_edge_liquidity_ok", (cid,))
        if cyc.get("distinct_protocol_families_ok", False):
            engine.add_fact("distinct_protocol_families_ok", (cid,))

    # Execute stratified Datalog fixpoint with why-provenance
    model = engine.run(provenance=True)

    matches: list[ArchetypeMatch] = []
    for row in model.query("archetype_match"):
        arch = str(row[0])
        target = str(row[1])
        sym_name = sym_by_id[target]["name"] if target in sym_by_id else target
        deriv = model.why("archetype_match", row)
        proof = deriv.explain() if deriv is not None else ""
        matches.append(
            ArchetypeMatch(
                archetype=arch,
                title=ARCHETYPE_TITLES.get(arch, arch),
                target_id=target,
                symbol_name=sym_name,
                proof_tree=proof,
            )
        )

    rejected: list[GuardChainRejection] = []
    for row in model.query("rejected_guarded_crank"):
        sid = str(row[0])
        sym_name = sym_by_id[sid]["name"] if sid in sym_by_id else sid
        guards = tuple(sorted(set(guard_details.get(sid, ["transitive_authz_guard"]))))
        rejected.append(
            GuardChainRejection(
                symbol_id=sid,
                symbol_name=sym_name,
                guards=guards,
                reason="rejected_authz_guard: keeper/role guard resolved via guard_chain_inspect + inheritance",
            )
        )

    no_authz = tuple(str(r[0]) for r in model.query("no_authz_guard"))
    guarded = tuple(str(r[0]) for r in model.query("has_authz_guard"))

    return ArchetypeEvaluationResult(
        matches=tuple(matches),
        rejected_guarded_cranks=tuple(rejected),
        no_authz_symbols=no_authz,
        guarded_symbols=guarded,
        datalog_model=model,
    )
