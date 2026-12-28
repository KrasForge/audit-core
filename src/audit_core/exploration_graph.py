"""Anchored Epistemic Exploration Graph (`basanos.exploration_graph-v1`).

Implements Part II (`v1.1`) of the Basanos Counter-ARTEX Hardening & Next-Gen
Exploration Architecture specification (Sections 5, 6, and 8.1 `SAB-ARTEX-06`):

- 4-table SQL store (`exp_anchors`, `exp_facts`, `exp_hypotheses`, `exp_intents`)
  plus partial unique index `idx_active_intent_lease` on active leases.
  Uses optional `duckdb` when installed and compatible, with seamless stdlib
  `sqlite3` SQL parity.
- Deterministic multi-substrate fact-chaining engine mirroring the stratified
  Souffle 2.5 rule packs in `logic/rules/exploration_chains/`.
- Depth-first Value-of-Information (VoI) hypothesis scheduler:
  `Score(h) = Criticality(a) * ChainCompleteness(h) * NoveltyDecay(attempts_a)`.
- Normalized probe AST deduplicator (`compute_probe_ast_sha256`) rejecting
  structurally equivalent probes differing only in variable/function names,
  comments, docstrings, or salt literals (`DUPLICATE_PROBE_AST_REJECTED`).
- Exclusive lease arbiter (`INTENT_LEASE_CONFLICT`) and hard novelty budget
  (`MAX_STAGNANT_TURNS = 4`) escalating blocked intents to Logos
  `coverage_blocker_diagnose`.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import json
import re
import sqlite3
import threading
import uuid
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:  # pragma: no cover - optional dependency
    import duckdb as _duckdb  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - default lean environment
    _duckdb = None

EXPLORATION_GRAPH_SCHEMA_VERSION = "basanos.exploration_graph-v1"
MAX_STAGNANT_TURNS = 4

VALID_COVERAGE_STATES: tuple[str, ...] = (
    "unexplored",
    "in_flight",
    "discharged_negative",
    "finding_confirmed",
    "blocked_decoy",
    "waived_signed",
)
RESOLVED_COVERAGE_STATES: frozenset[str] = frozenset(
    {"discharged_negative", "finding_confirmed", "waived_signed"}
)
DISCHARGED_COVERAGE_STATES: frozenset[str] = frozenset(
    {"discharged_negative", "waived_signed"}
)

VALID_HYPOTHESIS_STATUSES: tuple[str, ...] = (
    "queued",
    "leased",
    "confirmed",
    "refuted_with_receipt",
    "exhausted_budget",
)

VALID_INTENT_STATUSES: tuple[str, ...] = (
    "leased",
    "completed",
    "aborted_duplicate",
    "timed_out",
)

EXPLORATION_CHAIN_RULES_DIR = (
    Path(__file__).resolve().parent / "logic" / "rules" / "exploration_chains"
)

_BUILTIN_NAMES: frozenset[str] = frozenset(dir(builtins))


class ExplorationGraphError(Exception):
    """Base error for exploration graph operations."""


class DuplicateProbeAstError(ExplorationGraphError):
    """Raised pre-execution when a normalized probe AST was already run on an anchor."""

    code: str = "DUPLICATE_PROBE_AST_REJECTED"

    def __init__(
        self,
        message: str = "DUPLICATE_PROBE_AST_REJECTED",
        *,
        target_anchor_id: str | None = None,
        probe_ast_sha256: str | None = None,
        existing_intent_id: str | None = None,
    ) -> None:
        if self.code not in message:
            message = f"{self.code}: {message}"
        super().__init__(message)
        self.target_anchor_id = target_anchor_id
        self.probe_ast_sha256 = probe_ast_sha256
        self.existing_intent_id = existing_intent_id


class IntentLeaseConflictError(ExplorationGraphError):
    """Raised when `idx_active_intent_lease` blocks a concurrent lease on `lease_key`."""

    code: str = "INTENT_LEASE_CONFLICT"

    def __init__(
        self,
        message: str = "INTENT_LEASE_CONFLICT",
        *,
        lease_key: str | None = None,
    ) -> None:
        if self.code not in message:
            message = f"{self.code}: {message}"
        super().__init__(message)
        self.lease_key = lease_key


@dataclass(frozen=True)
class AnchorRecord:
    """Row from `exp_anchors` establishing the explicit coverage denominator."""

    anchor_id: str
    substrate: str
    anchor_kind: str
    file_path: str
    line_start: int
    privilege_boundary: str
    criticality_weight: float = 1.0
    coverage_state: str = "unexplored"
    discharge_ref_id: str | None = None


@dataclass(frozen=True)
class FactRecord:
    """Atomic observed fact row from `exp_facts`."""

    fact_id: str
    anchor_id: str
    fact_predicate: str
    confidence: float
    source_phase: str
    producer_id: str
    artifact_sha256: str
    structured_args: dict[str, Any]
    created_at: str


@dataclass(frozen=True)
class HypothesisRecord:
    """Multi-step chained or specialist-proposed hypothesis row from `exp_hypotheses`."""

    hypothesis_id: str
    primary_anchor_id: str
    attack_class: str
    supporting_fact_ids: tuple[str, ...]
    priority_score: float
    status: str = "queued"


@dataclass(frozen=True)
class IntentRecord:
    """Leased micro-intent execution row from `exp_intents`."""

    intent_id: str
    hypothesis_id: str
    target_anchor_id: str
    lease_key: str
    probe_ast_sha256: str | None
    worker_cell_id: str | None
    max_wall_sec: int = 480
    max_tool_turns: int = 18
    status: str = "leased"
    emitted_fact_ids: tuple[str, ...] = ()
    result_ref_id: str | None = None
    started_at: str = ""
    finished_at: str | None = None


@dataclass(frozen=True)
class StagnationDecision:
    """Outcome of recording per-turn novelty progress on a leased micro-intent."""

    intent_id: str
    stagnant_turns: int
    max_stagnant_turns: int
    escalate_to_logos: bool
    reason: str | None = None
    target_tool: str | None = None


@dataclass(frozen=True)
class ChainRuleSpec:
    """Declarative specification matching a stratified Souffle chain rule."""

    rule_id: str
    substrate: str
    attack_class: str
    required_predicates: tuple[str, ...]
    base_score: float
    primary_predicate: str
    allow_cross_anchor: bool = False


CHAIN_RULE_SPECS: tuple[ChainRuleSpec, ...] = (
    ChainRuleSpec(
        rule_id="chain_app_service::chained_idor_admin_takeover",
        substrate="app_service",
        attack_class="chained_idor_admin_takeover",
        required_predicates=(
            "undocumented_route",
            "missing_authz_dominator",
            "predictable_resource_id",
        ),
        base_score=9.4,
        primary_predicate="undocumented_route",
        allow_cross_anchor=False,
    ),
    ChainRuleSpec(
        rule_id="chain_app_service::multi_step_jwt_admin_takeover",
        substrate="app_service",
        attack_class="multi_step_jwt_admin_takeover",
        required_predicates=(
            "exposed_sourcemap",
            "verbose_deser_error",
            "dynamic_jwt_alg",
        ),
        base_score=9.6,
        primary_predicate="dynamic_jwt_alg",
        allow_cross_anchor=True,
    ),
    ChainRuleSpec(
        rule_id="chain_evm_protocol::read_only_reentrancy_collateral_inflation",
        substrate="evm_protocol",
        attack_class="read_only_reentrancy_collateral_inflation",
        required_predicates=(
            "external_callback_before_state_sync",
            "share_price_reads_cached_reserve",
        ),
        base_score=9.8,
        primary_predicate="share_price_reads_cached_reserve",
        allow_cross_anchor=True,
    ),
    ChainRuleSpec(
        rule_id="chain_evm_protocol::flashloan_dust_insolvency",
        substrate="evm_protocol",
        attack_class="flashloan_dust_insolvency",
        required_predicates=(
            "rounding_dust_favors_depositor",
            "unbounded_flashloan_mint_burn",
        ),
        base_score=9.1,
        primary_predicate="rounding_dust_favors_depositor",
        allow_cross_anchor=False,
    ),
    ChainRuleSpec(
        rule_id="chain_hw_rtl::metastable_dma_privilege_escape",
        substrate="hw_rtl",
        attack_class="metastable_dma_privilege_escape",
        required_predicates=(
            "multi_bit_unsync_cdc",
            "controls_dma_bounds_check",
        ),
        base_score=9.2,
        primary_predicate="controls_dma_bounds_check",
        allow_cross_anchor=False,
    ),
    ChainRuleSpec(
        rule_id="chain_hw_rtl::shadow_debug_key_exfil_chain",
        substrate="hw_rtl",
        attack_class="shadow_debug_key_exfil_chain",
        required_predicates=(
            "secret_reg_reaches_mux",
            "unprivileged_debug_trigger",
        ),
        base_score=9.4,
        primary_predicate="secret_reg_reaches_mux",
        allow_cross_anchor=False,
    ),
    ChainRuleSpec(
        rule_id="chain_systems_native::heap_buffer_overflow_rce",
        substrate="systems_native",
        attack_class="heap_buffer_overflow_rce",
        required_predicates=(
            "unbounded_user_len",
            "unchecked_memcpy_sink",
        ),
        base_score=9.5,
        primary_predicate="unchecked_memcpy_sink",
        allow_cross_anchor=False,
    ),
    ChainRuleSpec(
        rule_id="chain_systems_native::use_after_free_double_free_escalation",
        substrate="systems_native",
        attack_class="use_after_free_double_free_escalation",
        required_predicates=(
            "aliasing_raw_ptr_escape",
            "unsynchronized_free_path",
        ),
        base_score=9.3,
        primary_predicate="unsynchronized_free_path",
        allow_cross_anchor=False,
    ),
)

_CHAIN_RULE_BY_ATTACK_CLASS: dict[str, ChainRuleSpec] = {
    rule.attack_class: rule for rule in CHAIN_RULE_SPECS
}


def list_souffle_chain_packs() -> dict[str, Path]:
    """Return the packaged stratified Souffle chain rule files keyed by substrate."""
    return {
        "app_service": EXPLORATION_CHAIN_RULES_DIR / "chain_app_service.dl",
        "evm_protocol": EXPLORATION_CHAIN_RULES_DIR / "chain_evm_protocol.dl",
        "systems_native": EXPLORATION_CHAIN_RULES_DIR / "chain_systems_native.dl",
        "hw_rtl": EXPLORATION_CHAIN_RULES_DIR / "chain_hw_rtl.dl",
    }


def _utc_now_iso() -> str:
    return datetime.now(tz=UTC).isoformat().replace("+00:00", "Z")


def compute_chain_completeness(
    attack_class: str,
    supporting_fact_ids: Sequence[str],
) -> float:
    """Compute ChainCompleteness(h) in (0, 1] from supporting fact chain length."""
    spec = _CHAIN_RULE_BY_ATTACK_CLASS.get(attack_class)
    required = len(spec.required_predicates) if spec is not None else 3
    count = len(supporting_fact_ids)
    if count <= 0:
        return 0.25
    return min(1.0, count / float(required))


def compute_novelty_decay(attempts: int) -> float:
    """Compute monotonically decreasing NoveltyDecay(attempts_a) = 1 / (1 + attempts)."""
    safe_attempts = max(0, int(attempts))
    return 1.0 / (1.0 + float(safe_attempts))


def compute_voi_score(
    criticality: float,
    chain_completeness: float,
    attempts: int,
) -> float:
    """Compute Score(h) = Criticality(a) * ChainCompleteness(h) * NoveltyDecay(attempts_a)."""
    return float(criticality) * float(chain_completeness) * compute_novelty_decay(attempts)


def _strip_docstring(body: list[ast.stmt]) -> list[ast.stmt]:
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        return body[1:]
    return body


class _PythonProbeNormalizer(ast.NodeTransformer):
    """Canonicalizes a Python probe AST for structural deduplication.

    - Strips docstrings (comments are already discarded by `ast.parse`).
    - Deterministically alpha-renames user-defined function/class names, arguments,
      exception bindings, import aliases, and non-builtin variable names to
      `v0`, `v1`, ...
    - Normalizes string, bytes, integer, and float salt literals while preserving
      booleans, `None`, operators, control flow, attribute names, keyword argument
      names, and imported module/symbol identities.
    """

    def __init__(self) -> None:
        super().__init__()
        self._name_map: dict[str, str] = {}

    def _canonical_ident(self, name: str, *, allow_builtin: bool = True) -> str:
        if allow_builtin and name in _BUILTIN_NAMES and name not in self._name_map:
            return name
        mapped = self._name_map.get(name)
        if mapped is None:
            mapped = f"v{len(self._name_map)}"
            self._name_map[name] = mapped
        return mapped

    def visit_Module(self, node: ast.Module) -> ast.AST:
        node.body = _strip_docstring(node.body)
        return self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> ast.AST:
        node.name = self._canonical_ident(node.name, allow_builtin=False)
        node.body = _strip_docstring(node.body)
        return self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> ast.AST:
        node.name = self._canonical_ident(node.name, allow_builtin=False)
        node.body = _strip_docstring(node.body)
        return self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
        node.name = self._canonical_ident(node.name, allow_builtin=False)
        node.body = _strip_docstring(node.body)
        return self.generic_visit(node)

    def visit_arg(self, node: ast.arg) -> ast.AST:
        node.arg = self._canonical_ident(node.arg, allow_builtin=False)
        return self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> ast.AST:
        for alias in node.names:
            bound_name = alias.asname if alias.asname else alias.name.split(".")[0]
            alias.asname = self._canonical_ident(bound_name, allow_builtin=False)
        return node

    def visit_ImportFrom(self, node: ast.ImportFrom) -> ast.AST:
        for alias in node.names:
            if alias.name == "*":
                continue
            bound_name = alias.asname if alias.asname else alias.name
            alias.asname = self._canonical_ident(bound_name, allow_builtin=False)
        return node

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> ast.AST:
        if node.name is not None:
            node.name = self._canonical_ident(node.name, allow_builtin=False)
        return self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> ast.AST:
        node.names = [self._canonical_ident(n, allow_builtin=False) for n in node.names]
        return node

    def visit_Nonlocal(self, node: ast.Nonlocal) -> ast.AST:
        node.names = [self._canonical_ident(n, allow_builtin=False) for n in node.names]
        return node

    def visit_Name(self, node: ast.Name) -> ast.AST:
        allow_builtin = not isinstance(node.ctx, ast.Store)
        node.id = self._canonical_ident(node.id, allow_builtin=allow_builtin)
        return node

    def visit_Constant(self, node: ast.Constant) -> ast.AST:
        val = node.value
        if val is None or isinstance(val, bool):
            return node
        if isinstance(val, str):
            return ast.copy_location(ast.Constant(value="<STR>"), node)
        if isinstance(val, bytes):
            return ast.copy_location(ast.Constant(value=b"<BYTES>"), node)
        if isinstance(val, int):
            return ast.copy_location(ast.Constant(value=0), node)
        if isinstance(val, float):
            return ast.copy_location(ast.Constant(value=0.0), node)
        return node


_NON_PYTHON_KEYWORDS: frozenset[str] = frozenset(
    {
        # Solidity / Foundry
        "pragma",
        "solidity",
        "contract",
        "interface",
        "library",
        "abstract",
        "function",
        "modifier",
        "event",
        "error",
        "struct",
        "enum",
        "mapping",
        "public",
        "external",
        "internal",
        "private",
        "view",
        "pure",
        "payable",
        "memory",
        "storage",
        "calldata",
        "returns",
        "return",
        "require",
        "revert",
        "assert",
        "emit",
        "uint",
        "uint256",
        "uint128",
        "uint64",
        "uint8",
        "int256",
        "address",
        "bool",
        "bytes",
        "bytes32",
        "string",
        "unchecked",
        "assembly",
        "new",
        "delete",
        "import",
        "is",
        "using",
        "for",
        "if",
        "else",
        "while",
        "do",
        "break",
        "continue",
        "try",
        "catch",
        "true",
        "false",
        # Rust
        "fn",
        "let",
        "mut",
        "pub",
        "use",
        "mod",
        "impl",
        "trait",
        "match",
        "loop",
        "in",
        "unsafe",
        "async",
        "await",
        "move",
        "ref",
        "where",
        "self",
        "Self",
        "crate",
        "super",
        "const",
        "static",
        "type",
        "as",
        "Some",
        "None",
        "Ok",
        "Err",
        "Vec",
        "String",
        "Option",
        "Result",
        "usize",
        "u64",
        "u32",
        "u8",
        # JS / TS
        "var",
        "class",
        "extends",
        "export",
        "default",
        "from",
        "switch",
        "case",
        "throw",
        "finally",
        "null",
        "undefined",
        "typeof",
        "instanceof",
        "of",
        "yield",
        "fetch",
        "Promise",
    }
)

_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_STRING_LITERAL_RE = re.compile(
    r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|`(?:\\.|[^`\\])*`'
)
_NUMBER_LITERAL_RE = re.compile(r"\b0[xX][0-9a-fA-F_]+\b|\b\d+(?:\.\d+)?\b")
_TOKEN_RE = re.compile(
    r"(<STR>|<NUM>|[A-Za-z_][A-Za-z0-9_]*|==|!=|<=|>=|&&|\|\||=>|->|::|\S)"
)


def _normalize_non_python_probe(source_code: str) -> str:
    stripped = _BLOCK_COMMENT_RE.sub(" ", source_code)
    stripped = _LINE_COMMENT_RE.sub(" ", stripped)
    stripped = _STRING_LITERAL_RE.sub(" <STR> ", stripped)
    stripped = _NUMBER_LITERAL_RE.sub(" <NUM> ", stripped)

    tokens = _TOKEN_RE.findall(stripped)
    ident_map: dict[str, str] = {}
    canonical: list[str] = []
    prev_tok = ""
    for tok in tokens:
        if tok in ("<STR>", "<NUM>"):
            canonical.append(tok)
        elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", tok):
            # Preserve keywords and member/property accesses (`obj.method`)
            if tok in _NON_PYTHON_KEYWORDS or prev_tok in (".", "::", "->"):
                canonical.append(tok)
            else:
                mapped = ident_map.get(tok)
                if mapped is None:
                    mapped = f"v{len(ident_map)}"
                    ident_map[tok] = mapped
                canonical.append(mapped)
        else:
            canonical.append(tok)
        prev_tok = tok
    return " ".join(canonical)


def compute_probe_ast_sha256(source_code: str, *, language: str = "python") -> str:
    """Compute a structural SHA-256 hash of a throwaway probe script.

    For Python, parses the AST via `ast.parse`, strips docstrings and comments,
    alpha-renames local variables/arguments/functions to `v0`, `v1`, ..., and
    normalizes string/bytes/number salt literals while preserving control flow,
    calls, operators, and attribute names.
    """
    lang = language.strip().lower()
    if lang in ("python", "py"):
        try:
            tree = ast.parse(source_code)
        except SyntaxError as exc:
            raise ValueError(f"Invalid Python probe source: {exc}") from exc
        normalized_tree = _PythonProbeNormalizer().visit(tree)
        ast.fix_missing_locations(normalized_tree)
        canonical = ast.dump(
            normalized_tree,
            annotate_fields=True,
            include_attributes=False,
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    canonical_text = _normalize_non_python_probe(source_code)
    return hashlib.sha256(f"{lang}:{canonical_text}".encode()).hexdigest()


_SQLITE_DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS exp_anchors (
        anchor_id           TEXT PRIMARY KEY,
        substrate           TEXT NOT NULL,
        anchor_kind         TEXT NOT NULL,
        file_path           TEXT NOT NULL,
        line_start          INTEGER NOT NULL,
        privilege_boundary  TEXT NOT NULL,
        criticality_weight  DOUBLE NOT NULL DEFAULT 1.0,
        coverage_state      TEXT NOT NULL DEFAULT 'unexplored' CHECK (coverage_state IN (
                              'unexplored', 'in_flight', 'discharged_negative', 'finding_confirmed', 'blocked_decoy', 'waived_signed'
                            )),
        discharge_ref_id    TEXT
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS exp_facts (
        fact_id             TEXT PRIMARY KEY,
        anchor_id           TEXT NOT NULL REFERENCES exp_anchors(anchor_id),
        fact_predicate      TEXT NOT NULL,
        confidence          DOUBLE NOT NULL CHECK (confidence BETWEEN 0.0 AND 1.0),
        source_phase        TEXT NOT NULL,
        producer_id         TEXT NOT NULL,
        artifact_sha256     TEXT NOT NULL,
        structured_args     JSON NOT NULL,
        created_at          TIMESTAMPTZ NOT NULL DEFAULT current_timestamp
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS exp_hypotheses (
        hypothesis_id       TEXT PRIMARY KEY,
        primary_anchor_id   TEXT NOT NULL REFERENCES exp_anchors(anchor_id),
        attack_class        TEXT NOT NULL,
        supporting_fact_ids TEXT NOT NULL,
        priority_score      DOUBLE NOT NULL,
        status              TEXT NOT NULL DEFAULT 'queued' CHECK (status IN (
                              'queued', 'leased', 'confirmed', 'refuted_with_receipt', 'exhausted_budget'
                            ))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS exp_intents (
        intent_id           TEXT PRIMARY KEY,
        hypothesis_id       TEXT NOT NULL REFERENCES exp_hypotheses(hypothesis_id),
        target_anchor_id    TEXT NOT NULL REFERENCES exp_anchors(anchor_id),
        lease_key           TEXT NOT NULL,
        probe_ast_sha256    TEXT,
        worker_cell_id      TEXT,
        max_wall_sec        INTEGER NOT NULL DEFAULT 480,
        max_tool_turns      INTEGER NOT NULL DEFAULT 18,
        status              TEXT NOT NULL CHECK (status IN (
                              'leased', 'completed', 'aborted_duplicate', 'timed_out'
                            )),
        emitted_fact_ids    TEXT NOT NULL DEFAULT '[]',
        result_ref_id       TEXT,
        started_at          TIMESTAMPTZ NOT NULL DEFAULT current_timestamp,
        finished_at         TIMESTAMPTZ
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_active_intent_lease
        ON exp_intents (lease_key)
        WHERE status = 'leased'
    """,
)

_DUCKDB_DDL_STATEMENTS: tuple[str, ...] = (
    _SQLITE_DDL_STATEMENTS[0],
    _SQLITE_DDL_STATEMENTS[1],
    """
    CREATE TABLE IF NOT EXISTS exp_hypotheses (
        hypothesis_id       TEXT PRIMARY KEY,
        primary_anchor_id   TEXT NOT NULL REFERENCES exp_anchors(anchor_id),
        attack_class        TEXT NOT NULL,
        supporting_fact_ids TEXT[] NOT NULL,
        priority_score      DOUBLE NOT NULL,
        status              TEXT NOT NULL DEFAULT 'queued' CHECK (status IN (
                              'queued', 'leased', 'confirmed', 'refuted_with_receipt', 'exhausted_budget'
                            ))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS exp_intents (
        intent_id           TEXT PRIMARY KEY,
        hypothesis_id       TEXT NOT NULL REFERENCES exp_hypotheses(hypothesis_id),
        target_anchor_id    TEXT NOT NULL REFERENCES exp_anchors(anchor_id),
        lease_key           TEXT NOT NULL,
        probe_ast_sha256    TEXT,
        worker_cell_id      TEXT,
        max_wall_sec        INTEGER NOT NULL DEFAULT 480,
        max_tool_turns      INTEGER NOT NULL DEFAULT 18,
        status              TEXT NOT NULL CHECK (status IN (
                              'leased', 'completed', 'aborted_duplicate', 'timed_out'
                            )),
        emitted_fact_ids    TEXT[] NOT NULL DEFAULT [],
        result_ref_id       TEXT,
        started_at          TIMESTAMPTZ NOT NULL DEFAULT current_timestamp,
        finished_at         TIMESTAMPTZ
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_active_intent_lease
        ON exp_intents (lease_key)
        WHERE status = 'leased'
    """,
)


class ExplorationGraphStore:
    """Persistent `basanos.exploration_graph-v1` SQL graph store & micro-intent planner."""

    schema_version: str = EXPLORATION_GRAPH_SCHEMA_VERSION

    def __init__(self, db_path: Path | str, *, backend: str = "auto") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._stagnant_turns: dict[str, int] = {}
        self._backend: str = "sqlite3"
        self._conn: Any = None

        if backend not in ("auto", "sqlite3", "duckdb"):
            raise ValueError(f"Unsupported backend: {backend}")

        if backend == "duckdb" or (backend == "auto" and _duckdb is not None):
            if _duckdb is None:
                raise RuntimeError("duckdb backend requested but duckdb is not installed")
            try:
                conn = _duckdb.connect(str(self.db_path))
                for stmt in _DUCKDB_DDL_STATEMENTS:
                    conn.execute(stmt)
                self._conn = conn
                self._backend = "duckdb"
                return
            except Exception:
                if backend == "duckdb":
                    raise
                # Fall back seamlessly to stdlib sqlite3 if duckdb lacks partial unique index support.

        conn_sqlite = sqlite3.connect(
            str(self.db_path),
            check_same_thread=False,
            isolation_level=None,
        )
        conn_sqlite.row_factory = sqlite3.Row
        conn_sqlite.execute("PRAGMA foreign_keys = ON")
        for stmt in _SQLITE_DDL_STATEMENTS:
            conn_sqlite.execute(stmt)
        self._conn = conn_sqlite
        self._backend = "sqlite3"

    @property
    def backend_name(self) -> str:
        """Active SQL backend (`'sqlite3'` or `'duckdb'`)."""
        return self._backend

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> ExplorationGraphStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    @staticmethod
    def compute_probe_ast_sha256(
        source_code: str,
        *,
        language: str = "python",
    ) -> str:
        return compute_probe_ast_sha256(source_code, language=language)

    def _encode_str_list(self, values: Sequence[str]) -> Any:
        if self._backend == "duckdb":
            return list(values)
        return json.dumps(list(values))

    def _decode_str_list(self, raw: Any) -> tuple[str, ...]:
        if raw is None:
            return ()
        if isinstance(raw, (list, tuple)):
            return tuple(str(v) for v in raw)
        parsed = json.loads(str(raw))
        return tuple(str(v) for v in parsed)

    def _encode_json(self, value: dict[str, Any]) -> str:
        return json.dumps(value, sort_keys=True)

    def _decode_json(self, raw: Any) -> dict[str, Any]:
        if isinstance(raw, dict):
            return dict(raw)
        if not raw:
            return {}
        parsed = json.loads(str(raw))
        return dict(parsed) if isinstance(parsed, dict) else {"value": parsed}

    def _fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[tuple[Any, ...]]:
        cursor = self._conn.execute(sql, list(params))
        rows = cursor.fetchall()
        return [tuple(r) for r in rows]

    def _fetchone(self, sql: str, params: Sequence[Any] = ()) -> tuple[Any, ...] | None:
        cursor = self._conn.execute(sql, list(params))
        row = cursor.fetchone()
        return tuple(row) if row is not None else None

    # ── Anchors ──────────────────────────────────────────────────────────────

    def upsert_anchor(
        self,
        anchor_id: str,
        substrate: str,
        anchor_kind: str,
        file_path: str,
        line_start: int,
        privilege_boundary: str,
        *,
        criticality_weight: float = 1.0,
        coverage_state: str = "unexplored",
        discharge_ref_id: str | None = None,
    ) -> AnchorRecord:
        if coverage_state not in VALID_COVERAGE_STATES:
            raise ValueError(f"Invalid coverage_state: {coverage_state}")
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO exp_anchors (
                    anchor_id, substrate, anchor_kind, file_path, line_start,
                    privilege_boundary, criticality_weight, coverage_state, discharge_ref_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(anchor_id) DO UPDATE SET
                    substrate = excluded.substrate,
                    anchor_kind = excluded.anchor_kind,
                    file_path = excluded.file_path,
                    line_start = excluded.line_start,
                    privilege_boundary = excluded.privilege_boundary,
                    criticality_weight = excluded.criticality_weight,
                    coverage_state = excluded.coverage_state,
                    discharge_ref_id = excluded.discharge_ref_id
                """,
                [
                    anchor_id,
                    substrate,
                    anchor_kind,
                    file_path,
                    int(line_start),
                    privilege_boundary,
                    float(criticality_weight),
                    coverage_state,
                    discharge_ref_id,
                ],
            )
        return AnchorRecord(
            anchor_id=anchor_id,
            substrate=substrate,
            anchor_kind=anchor_kind,
            file_path=file_path,
            line_start=int(line_start),
            privilege_boundary=privilege_boundary,
            criticality_weight=float(criticality_weight),
            coverage_state=coverage_state,
            discharge_ref_id=discharge_ref_id,
        )

    def get_anchor(self, anchor_id: str) -> AnchorRecord | None:
        with self._lock:
            row = self._fetchone(
                """
                SELECT anchor_id, substrate, anchor_kind, file_path, line_start,
                       privilege_boundary, criticality_weight, coverage_state, discharge_ref_id
                FROM exp_anchors
                WHERE anchor_id = ?
                """,
                [anchor_id],
            )
        if row is None:
            return None
        return self._row_to_anchor(row)

    def list_anchors(
        self,
        *,
        substrate: str | None = None,
        coverage_state: str | None = None,
    ) -> list[AnchorRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if substrate is not None:
            clauses.append("substrate = ?")
            params.append(substrate)
        if coverage_state is not None:
            clauses.append("coverage_state = ?")
            params.append(coverage_state)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._fetchall(
                f"""
                SELECT anchor_id, substrate, anchor_kind, file_path, line_start,
                       privilege_boundary, criticality_weight, coverage_state, discharge_ref_id
                FROM exp_anchors
                {where}
                ORDER BY anchor_id ASC
                """,
                params,
            )
        return [self._row_to_anchor(r) for r in rows]

    def update_anchor_coverage(
        self,
        anchor_id: str,
        coverage_state: str,
        discharge_ref_id: str | None = None,
    ) -> AnchorRecord:
        if coverage_state not in VALID_COVERAGE_STATES:
            raise ValueError(f"Invalid coverage_state: {coverage_state}")
        with self._lock:
            existing = self.get_anchor(anchor_id)
            if existing is None:
                raise KeyError(f"Unknown anchor_id: {anchor_id}")
            self._conn.execute(
                """
                UPDATE exp_anchors
                SET coverage_state = ?, discharge_ref_id = ?
                WHERE anchor_id = ?
                """,
                [coverage_state, discharge_ref_id, anchor_id],
            )
            updated = self.get_anchor(anchor_id)
        assert updated is not None
        return updated

    @staticmethod
    def _row_to_anchor(row: tuple[Any, ...]) -> AnchorRecord:
        return AnchorRecord(
            anchor_id=str(row[0]),
            substrate=str(row[1]),
            anchor_kind=str(row[2]),
            file_path=str(row[3]),
            line_start=int(row[4]),
            privilege_boundary=str(row[5]),
            criticality_weight=float(row[6]),
            coverage_state=str(row[7]),
            discharge_ref_id=str(row[8]) if row[8] is not None else None,
        )

    # ── Facts ────────────────────────────────────────────────────────────────

    def record_fact(
        self,
        anchor_id: str,
        fact_predicate: str,
        confidence: float,
        source_phase: str,
        producer_id: str,
        artifact_sha256: str,
        structured_args: dict[str, Any] | None = None,
        *,
        fact_id: str | None = None,
        synthesize: bool = False,
    ) -> FactRecord:
        if not (0.0 <= float(confidence) <= 1.0):
            raise ValueError(f"confidence must be in [0.0, 1.0], got {confidence}")
        fid = fact_id or f"fact_{uuid.uuid4().hex[:16]}"
        args_payload = dict(structured_args) if structured_args is not None else {}
        created_at = _utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO exp_facts (
                    fact_id, anchor_id, fact_predicate, confidence, source_phase,
                    producer_id, artifact_sha256, structured_args, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    fid,
                    anchor_id,
                    fact_predicate,
                    float(confidence),
                    source_phase,
                    producer_id,
                    artifact_sha256,
                    self._encode_json(args_payload),
                    created_at,
                ],
            )
            if synthesize:
                self.synthesize_chained_hypotheses()
        return FactRecord(
            fact_id=fid,
            anchor_id=anchor_id,
            fact_predicate=fact_predicate,
            confidence=float(confidence),
            source_phase=source_phase,
            producer_id=producer_id,
            artifact_sha256=artifact_sha256,
            structured_args=args_payload,
            created_at=created_at,
        )

    def list_facts(
        self,
        *,
        anchor_id: str | None = None,
        fact_predicate: str | None = None,
    ) -> list[FactRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if anchor_id is not None:
            clauses.append("anchor_id = ?")
            params.append(anchor_id)
        if fact_predicate is not None:
            clauses.append("fact_predicate = ?")
            params.append(fact_predicate)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._fetchall(
                f"""
                SELECT fact_id, anchor_id, fact_predicate, confidence, source_phase,
                       producer_id, artifact_sha256, structured_args, created_at
                FROM exp_facts
                {where}
                ORDER BY created_at ASC, fact_id ASC
                """,
                params,
            )
        return [self._row_to_fact(r) for r in rows]

    def _row_to_fact(self, row: tuple[Any, ...]) -> FactRecord:
        return FactRecord(
            fact_id=str(row[0]),
            anchor_id=str(row[1]),
            fact_predicate=str(row[2]),
            confidence=float(row[3]),
            source_phase=str(row[4]),
            producer_id=str(row[5]),
            artifact_sha256=str(row[6]),
            structured_args=self._decode_json(row[7]),
            created_at=str(row[8]),
        )

    # ── Hypotheses & Deterministic Multi-Substrate Fact Chaining ─────────────

    def upsert_hypothesis(
        self,
        hypothesis_id: str,
        primary_anchor_id: str,
        attack_class: str,
        supporting_fact_ids: Sequence[str],
        priority_score: float,
        *,
        status: str = "queued",
    ) -> HypothesisRecord:
        if status not in VALID_HYPOTHESIS_STATUSES:
            raise ValueError(f"Invalid hypothesis status: {status}")
        fact_tuple = tuple(supporting_fact_ids)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO exp_hypotheses (
                    hypothesis_id, primary_anchor_id, attack_class,
                    supporting_fact_ids, priority_score, status
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(hypothesis_id) DO UPDATE SET
                    primary_anchor_id = excluded.primary_anchor_id,
                    attack_class = excluded.attack_class,
                    supporting_fact_ids = excluded.supporting_fact_ids,
                    priority_score = excluded.priority_score,
                    status = excluded.status
                """,
                [
                    hypothesis_id,
                    primary_anchor_id,
                    attack_class,
                    self._encode_str_list(fact_tuple),
                    float(priority_score),
                    status,
                ],
            )
        return HypothesisRecord(
            hypothesis_id=hypothesis_id,
            primary_anchor_id=primary_anchor_id,
            attack_class=attack_class,
            supporting_fact_ids=fact_tuple,
            priority_score=float(priority_score),
            status=status,
        )

    def get_hypothesis(self, hypothesis_id: str) -> HypothesisRecord | None:
        with self._lock:
            row = self._fetchone(
                """
                SELECT hypothesis_id, primary_anchor_id, attack_class,
                       supporting_fact_ids, priority_score, status
                FROM exp_hypotheses
                WHERE hypothesis_id = ?
                """,
                [hypothesis_id],
            )
        if row is None:
            return None
        return self._row_to_hypothesis(row)

    def list_hypotheses(self, *, status: str | None = None) -> list[HypothesisRecord]:
        where = "WHERE status = ?" if status is not None else ""
        params = [status] if status is not None else []
        with self._lock:
            rows = self._fetchall(
                f"""
                SELECT hypothesis_id, primary_anchor_id, attack_class,
                       supporting_fact_ids, priority_score, status
                FROM exp_hypotheses
                {where}
                ORDER BY priority_score DESC, hypothesis_id ASC
                """,
                params,
            )
        return [self._row_to_hypothesis(r) for r in rows]

    def _row_to_hypothesis(self, row: tuple[Any, ...]) -> HypothesisRecord:
        return HypothesisRecord(
            hypothesis_id=str(row[0]),
            primary_anchor_id=str(row[1]),
            attack_class=str(row[2]),
            supporting_fact_ids=self._decode_str_list(row[3]),
            priority_score=float(row[4]),
            status=str(row[5]),
        )

    def synthesize_chained_hypotheses(self) -> list[HypothesisRecord]:
        """Run deterministic multi-substrate chain rules over `exp_facts`.

        Mirrors the stratified Souffle chain rule packs in
        `src/audit_core/logic/rules/exploration_chains/`:
        - `app_service`: `chained_idor_admin_takeover`, `multi_step_jwt_admin_takeover`
        - `evm_protocol`: `read_only_reentrancy_collateral_inflation`, `flashloan_dust_insolvency`
        - `hw_rtl`: `metastable_dma_privilege_escape`, `shadow_debug_key_exfil_chain`
        - `systems_native`: `heap_buffer_overflow_rce`, `use_after_free_double_free_escalation`

        Respects stratified negation: anchors in `discharged_negative` or
        `waived_signed` do not synthesize new hypotheses. Idempotent across
        repeated invocations.
        """
        with self._lock:
            anchors_by_id = {a.anchor_id: a for a in self.list_anchors()}
            facts = self.list_facts()
            attempts_by_anchor = self._count_attempts_by_anchor()

            # Group facts by (anchor_id, predicate) and by (substrate, predicate)
            by_anchor_pred: dict[tuple[str, str], list[FactRecord]] = {}
            by_substrate_pred: dict[tuple[str, str], list[FactRecord]] = {}
            for fact in facts:
                anchor = anchors_by_id.get(fact.anchor_id)
                if anchor is None:
                    continue
                by_anchor_pred.setdefault((fact.anchor_id, fact.fact_predicate), []).append(fact)
                by_substrate_pred.setdefault((anchor.substrate, fact.fact_predicate), []).append(
                    fact
                )

            synthesized: list[HypothesisRecord] = []
            seen_ids: set[str] = set()

            for rule in CHAIN_RULE_SPECS:
                matches: list[tuple[str, tuple[str, ...]]] = []

                if not rule.allow_cross_anchor:
                    for anchor_id, anchor in anchors_by_id.items():
                        if anchor.substrate != rule.substrate:
                            continue
                        if anchor.coverage_state in DISCHARGED_COVERAGE_STATES:
                            continue
                        selected_ids: list[str] = []
                        complete = True
                        for pred in rule.required_predicates:
                            candidates = by_anchor_pred.get((anchor_id, pred), [])
                            if not candidates:
                                complete = False
                                break
                            best = max(candidates, key=lambda f: (f.confidence, f.fact_id))
                            selected_ids.append(best.fact_id)
                        if complete:
                            matches.append((anchor_id, tuple(selected_ids)))
                else:
                    # Cross-anchor (and same-anchor) matching within substrate.
                    primary_facts = by_substrate_pred.get(
                        (rule.substrate, rule.primary_predicate), []
                    )
                    for primary_fact in primary_facts:
                        primary_anchor = anchors_by_id.get(primary_fact.anchor_id)
                        if (
                            primary_anchor is None
                            or primary_anchor.coverage_state in DISCHARGED_COVERAGE_STATES
                        ):
                            continue
                        linked_hint = (
                            primary_fact.structured_args.get("pool_anchor_id")
                            or primary_fact.structured_args.get("linked_anchor_id")
                            or primary_fact.structured_args.get("source_anchor_id")
                        )
                        selected_ids = []
                        complete = True
                        for pred in rule.required_predicates:
                            if pred == rule.primary_predicate:
                                selected_ids.append(primary_fact.fact_id)
                                continue
                            # Prefer same-anchor fact, then explicitly linked anchor, then substrate-wide.
                            same_anchor_cands = by_anchor_pred.get(
                                (primary_fact.anchor_id, pred), []
                            )
                            linked_cands = (
                                by_anchor_pred.get((str(linked_hint), pred), [])
                                if linked_hint
                                else []
                            )
                            substrate_cands = by_substrate_pred.get((rule.substrate, pred), [])
                            pool = same_anchor_cands or linked_cands or substrate_cands
                            if not pool:
                                complete = False
                                break
                            best = max(pool, key=lambda f: (f.confidence, f.fact_id))
                            selected_ids.append(best.fact_id)
                        if complete:
                            matches.append((primary_fact.anchor_id, tuple(selected_ids)))

                for primary_anchor_id, fact_ids in matches:
                    chain_key = f"{rule.attack_class}|{primary_anchor_id}|{','.join(fact_ids)}"
                    digest = hashlib.sha256(chain_key.encode("utf-8")).hexdigest()[:12]
                    hyp_id = f"hyp:{rule.attack_class}:{digest}"
                    if hyp_id in seen_ids:
                        continue
                    seen_ids.add(hyp_id)

                    existing = self.get_hypothesis(hyp_id)
                    if existing is not None:
                        synthesized.append(existing)
                        continue

                    anchor = anchors_by_id[primary_anchor_id]
                    completeness = compute_chain_completeness(rule.attack_class, fact_ids)
                    attempts = attempts_by_anchor.get(primary_anchor_id, 0)
                    voi_score = compute_voi_score(
                        anchor.criticality_weight,
                        completeness,
                        attempts,
                    )
                    # Store initial priority score as VoI score weighted by base rule impact.
                    initial_score = round(voi_score * rule.base_score, 6)
                    hyp = self.upsert_hypothesis(
                        hypothesis_id=hyp_id,
                        primary_anchor_id=primary_anchor_id,
                        attack_class=rule.attack_class,
                        supporting_fact_ids=fact_ids,
                        priority_score=initial_score,
                        status="queued",
                    )
                    synthesized.append(hyp)

            synthesized.sort(key=lambda h: (-h.priority_score, h.hypothesis_id))
            return synthesized

    def _count_attempts_by_anchor(self) -> dict[str, int]:
        rows = self._fetchall(
            """
            SELECT target_anchor_id, COUNT(*)
            FROM exp_intents
            GROUP BY target_anchor_id
            """
        )
        return {str(r[0]): int(r[1]) for r in rows}

    def rank_queued_hypotheses(self) -> list[HypothesisRecord]:
        """Rank all `queued` hypotheses using the exact depth-first VoI formula.

        `Score(h) = Criticality(a) * ChainCompleteness(h) * NoveltyDecay(attempts_a)`
        """
        with self._lock:
            anchors_by_id = {a.anchor_id: a for a in self.list_anchors()}
            queued = self.list_hypotheses(status="queued")
            attempts_by_anchor = self._count_attempts_by_anchor()

            ranked: list[HypothesisRecord] = []
            for hyp in queued:
                anchor = anchors_by_id.get(hyp.primary_anchor_id)
                criticality = anchor.criticality_weight if anchor is not None else 1.0
                completeness = compute_chain_completeness(
                    hyp.attack_class,
                    hyp.supporting_fact_ids,
                )
                attempts = attempts_by_anchor.get(hyp.primary_anchor_id, 0)
                score = compute_voi_score(criticality, completeness, attempts)
                self._conn.execute(
                    """
                    UPDATE exp_hypotheses
                    SET priority_score = ?
                    WHERE hypothesis_id = ?
                    """,
                    [score, hyp.hypothesis_id],
                )
                ranked.append(
                    HypothesisRecord(
                        hypothesis_id=hyp.hypothesis_id,
                        primary_anchor_id=hyp.primary_anchor_id,
                        attack_class=hyp.attack_class,
                        supporting_fact_ids=hyp.supporting_fact_ids,
                        priority_score=score,
                        status=hyp.status,
                    )
                )
            ranked.sort(key=lambda h: (-h.priority_score, h.hypothesis_id))
            return ranked

    # ── Leased Micro-Intents, AST Dedup & Stagnation Escalation ──────────────

    def acquire_intent_lease(
        self,
        hypothesis_id: str,
        target_anchor_id: str,
        lease_key: str,
        *,
        probe_source: str | None = None,
        probe_language: str = "python",
        worker_cell_id: str | None = None,
        max_wall_sec: int = 480,
        max_tool_turns: int = 18,
        intent_id: str | None = None,
    ) -> IntentRecord:
        """Acquire an exclusive micro-intent lease after AST probe deduplication.

        Raises:
            DuplicateProbeAstError: If `(target_anchor_id, probe_ast_sha256)`
                already exists in `exp_intents` (`DUPLICATE_PROBE_AST_REJECTED`).
            IntentLeaseConflictError: If `lease_key` is currently held by another
                active `leased` intent (`INTENT_LEASE_CONFLICT` via
                `idx_active_intent_lease`).
        """
        iid = intent_id or f"intent_{uuid.uuid4().hex[:16]}"
        probe_hash = (
            compute_probe_ast_sha256(probe_source, language=probe_language)
            if probe_source is not None
            else None
        )
        started_at = _utc_now_iso()

        with self._lock:
            if probe_hash is not None:
                dup_row = self._fetchone(
                    """
                    SELECT intent_id
                    FROM exp_intents
                    WHERE target_anchor_id = ?
                      AND probe_ast_sha256 = ?
                      AND status != 'aborted_duplicate'
                    LIMIT 1
                    """,
                    [target_anchor_id, probe_hash],
                )
                if dup_row is not None:
                    existing_intent_id = str(dup_row[0])
                    # Record aborted_duplicate attempt without holding an active lease.
                    self._conn.execute(
                        """
                        INSERT INTO exp_intents (
                            intent_id, hypothesis_id, target_anchor_id, lease_key,
                            probe_ast_sha256, worker_cell_id, max_wall_sec, max_tool_turns,
                            status, emitted_fact_ids, result_ref_id, started_at, finished_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'aborted_duplicate', ?, ?, ?, ?)
                        """,
                        [
                            iid,
                            hypothesis_id,
                            target_anchor_id,
                            lease_key,
                            probe_hash,
                            worker_cell_id,
                            int(max_wall_sec),
                            int(max_tool_turns),
                            self._encode_str_list(()),
                            f"duplicate_of:{existing_intent_id}",
                            started_at,
                            started_at,
                        ],
                    )
                    raise DuplicateProbeAstError(
                        "DUPLICATE_PROBE_AST_REJECTED",
                        target_anchor_id=target_anchor_id,
                        probe_ast_sha256=probe_hash,
                        existing_intent_id=existing_intent_id,
                    )

            try:
                self._conn.execute(
                    """
                    INSERT INTO exp_intents (
                        intent_id, hypothesis_id, target_anchor_id, lease_key,
                        probe_ast_sha256, worker_cell_id, max_wall_sec, max_tool_turns,
                        status, emitted_fact_ids, result_ref_id, started_at, finished_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'leased', ?, NULL, ?, NULL)
                    """,
                    [
                        iid,
                        hypothesis_id,
                        target_anchor_id,
                        lease_key,
                        probe_hash,
                        worker_cell_id,
                        int(max_wall_sec),
                        int(max_tool_turns),
                        self._encode_str_list(()),
                        started_at,
                    ],
                )
            except Exception as exc:
                err_msg = str(exc).lower()
                if (
                    "unique" in err_msg
                    or "constraint" in err_msg
                    or "idx_active_intent_lease" in err_msg
                    or "lease_key" in err_msg
                ):
                    if "foreign key" not in err_msg:
                        raise IntentLeaseConflictError(
                            "INTENT_LEASE_CONFLICT",
                            lease_key=lease_key,
                        ) from exc
                raise

            self._conn.execute(
                """
                UPDATE exp_hypotheses
                SET status = 'leased'
                WHERE hypothesis_id = ? AND status = 'queued'
                """,
                [hypothesis_id],
            )
            self._conn.execute(
                """
                UPDATE exp_anchors
                SET coverage_state = 'in_flight'
                WHERE anchor_id = ? AND coverage_state = 'unexplored'
                """,
                [target_anchor_id],
            )
            self._stagnant_turns[iid] = 0

        return IntentRecord(
            intent_id=iid,
            hypothesis_id=hypothesis_id,
            target_anchor_id=target_anchor_id,
            lease_key=lease_key,
            probe_ast_sha256=probe_hash,
            worker_cell_id=worker_cell_id,
            max_wall_sec=int(max_wall_sec),
            max_tool_turns=int(max_tool_turns),
            status="leased",
            emitted_fact_ids=(),
            result_ref_id=None,
            started_at=started_at,
            finished_at=None,
        )

    def get_intent(self, intent_id: str) -> IntentRecord | None:
        with self._lock:
            row = self._fetchone(
                """
                SELECT intent_id, hypothesis_id, target_anchor_id, lease_key,
                       probe_ast_sha256, worker_cell_id, max_wall_sec, max_tool_turns,
                       status, emitted_fact_ids, result_ref_id, started_at, finished_at
                FROM exp_intents
                WHERE intent_id = ?
                """,
                [intent_id],
            )
        if row is None:
            return None
        return self._row_to_intent(row)

    def list_intents(
        self,
        *,
        status: str | None = None,
        target_anchor_id: str | None = None,
    ) -> list[IntentRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if target_anchor_id is not None:
            clauses.append("target_anchor_id = ?")
            params.append(target_anchor_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._fetchall(
                f"""
                SELECT intent_id, hypothesis_id, target_anchor_id, lease_key,
                       probe_ast_sha256, worker_cell_id, max_wall_sec, max_tool_turns,
                       status, emitted_fact_ids, result_ref_id, started_at, finished_at
                FROM exp_intents
                {where}
                ORDER BY started_at ASC, intent_id ASC
                """,
                params,
            )
        return [self._row_to_intent(r) for r in rows]

    def _row_to_intent(self, row: tuple[Any, ...]) -> IntentRecord:
        return IntentRecord(
            intent_id=str(row[0]),
            hypothesis_id=str(row[1]),
            target_anchor_id=str(row[2]),
            lease_key=str(row[3]),
            probe_ast_sha256=str(row[4]) if row[4] is not None else None,
            worker_cell_id=str(row[5]) if row[5] is not None else None,
            max_wall_sec=int(row[6]),
            max_tool_turns=int(row[7]),
            status=str(row[8]),
            emitted_fact_ids=self._decode_str_list(row[9]),
            result_ref_id=str(row[10]) if row[10] is not None else None,
            started_at=str(row[11]),
            finished_at=str(row[12]) if row[12] is not None else None,
        )

    def complete_intent(
        self,
        intent_id: str,
        *,
        status: str = "completed",
        emitted_fact_ids: Iterable[str] = (),
        result_ref_id: str | None = None,
    ) -> IntentRecord:
        if status not in VALID_INTENT_STATUSES or status == "leased":
            raise ValueError(f"Terminal intent status required, got: {status}")
        emitted = tuple(emitted_fact_ids)
        finished_at = _utc_now_iso()
        with self._lock:
            existing = self.get_intent(intent_id)
            if existing is None:
                raise KeyError(f"Unknown intent_id: {intent_id}")
            self._conn.execute(
                """
                UPDATE exp_intents
                SET status = ?, emitted_fact_ids = ?, result_ref_id = ?, finished_at = ?
                WHERE intent_id = ?
                """,
                [
                    status,
                    self._encode_str_list(emitted),
                    result_ref_id,
                    finished_at,
                    intent_id,
                ],
            )
            self._stagnant_turns.pop(intent_id, None)
            updated = self.get_intent(intent_id)
        assert updated is not None
        return updated

    def record_turn_progress(
        self,
        intent_id: str,
        *,
        new_facts_count: int = 0,
        coverage_delta: int = 0,
        guard_advanced: bool = False,
    ) -> StagnationDecision:
        """Track per-turn novelty budget and escalate to Logos Z3 after 4 stagnant turns."""
        with self._lock:
            intent = self.get_intent(intent_id)
            if intent is None:
                raise KeyError(f"Unknown intent_id: {intent_id}")

            made_progress = (
                int(new_facts_count) > 0 or int(coverage_delta) > 0 or bool(guard_advanced)
            )
            if made_progress:
                self._stagnant_turns[intent_id] = 0
                return StagnationDecision(
                    intent_id=intent_id,
                    stagnant_turns=0,
                    max_stagnant_turns=MAX_STAGNANT_TURNS,
                    escalate_to_logos=False,
                    reason=None,
                    target_tool=None,
                )

            stagnant = self._stagnant_turns.get(intent_id, 0) + 1
            self._stagnant_turns[intent_id] = stagnant

            if stagnant >= MAX_STAGNANT_TURNS:
                finished_at = _utc_now_iso()
                result_ref = intent.result_ref_id or "logos:coverage_blocker_diagnose"
                self._conn.execute(
                    """
                    UPDATE exp_intents
                    SET status = 'timed_out', result_ref_id = ?, finished_at = ?
                    WHERE intent_id = ? AND status = 'leased'
                    """,
                    [result_ref, finished_at, intent_id],
                )
                self._conn.execute(
                    """
                    UPDATE exp_hypotheses
                    SET status = 'exhausted_budget'
                    WHERE hypothesis_id = ? AND status = 'leased'
                    """,
                    [intent.hypothesis_id],
                )
                return StagnationDecision(
                    intent_id=intent_id,
                    stagnant_turns=stagnant,
                    max_stagnant_turns=MAX_STAGNANT_TURNS,
                    escalate_to_logos=True,
                    reason="MAX_STAGNANT_TURNS_EXCEEDED",
                    target_tool="coverage_blocker_diagnose",
                )

            return StagnationDecision(
                intent_id=intent_id,
                stagnant_turns=stagnant,
                max_stagnant_turns=MAX_STAGNANT_TURNS,
                escalate_to_logos=False,
                reason=None,
                target_tool=None,
            )

    # ── Coverage Denominator Accounting (Modulo #057) ────────────────────────

    def coverage_summary(self) -> dict[str, Any]:
        """Return explicit coverage-denominator statistics for Modulo `#057`."""
        with self._lock:
            anchors = self.list_anchors()
            active_row = self._fetchone(
                "SELECT COUNT(*) FROM exp_intents WHERE status = 'leased'"
            )
            queued_row = self._fetchone(
                "SELECT COUNT(*) FROM exp_hypotheses WHERE status = 'queued'"
            )

        by_state: dict[str, int] = dict.fromkeys(VALID_COVERAGE_STATES, 0)
        by_substrate: dict[str, dict[str, Any]] = {}

        for anchor in anchors:
            by_state[anchor.coverage_state] = by_state.get(anchor.coverage_state, 0) + 1
            sub_entry = by_substrate.setdefault(
                anchor.substrate,
                {
                    "total": 0,
                    "resolved": 0,
                    "by_coverage_state": dict.fromkeys(VALID_COVERAGE_STATES, 0),
                },
            )
            sub_entry["total"] += 1
            sub_entry["by_coverage_state"][anchor.coverage_state] += 1
            if anchor.coverage_state in RESOLVED_COVERAGE_STATES:
                sub_entry["resolved"] += 1

        total = len(anchors)
        resolved = sum(by_state[state] for state in RESOLVED_COVERAGE_STATES)
        unresolved = total - resolved
        coverage_ratio = (resolved / float(total)) if total > 0 else 0.0

        return {
            "schema_version": EXPLORATION_GRAPH_SCHEMA_VERSION,
            "total_anchors": total,
            "resolved_anchors": resolved,
            "unresolved_anchors": unresolved,
            "blocked_decoy_anchors": by_state["blocked_decoy"],
            "coverage_ratio": coverage_ratio,
            "by_coverage_state": by_state,
            "by_substrate": by_substrate,
            "active_leases": int(active_row[0]) if active_row is not None else 0,
            "queued_hypotheses": int(queued_row[0]) if queued_row is not None else 0,
        }


__all__ = [
    "CHAIN_RULE_SPECS",
    "DISCHARGED_COVERAGE_STATES",
    "EXPLORATION_CHAIN_RULES_DIR",
    "EXPLORATION_GRAPH_SCHEMA_VERSION",
    "MAX_STAGNANT_TURNS",
    "RESOLVED_COVERAGE_STATES",
    "VALID_COVERAGE_STATES",
    "VALID_HYPOTHESIS_STATUSES",
    "VALID_INTENT_STATUSES",
    "AnchorRecord",
    "ChainRuleSpec",
    "DuplicateProbeAstError",
    "ExplorationGraphError",
    "ExplorationGraphStore",
    "FactRecord",
    "HypothesisRecord",
    "IntentLeaseConflictError",
    "IntentRecord",
    "StagnationDecision",
    "compute_chain_completeness",
    "compute_novelty_decay",
    "compute_probe_ast_sha256",
    "compute_voi_score",
    "list_souffle_chain_packs",
]
