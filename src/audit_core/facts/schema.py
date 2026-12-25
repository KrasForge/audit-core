"""Frozen ``basanos.facts-v1`` 10-table Code Property Graph schema & exporters.

Implements BASANOS-216:
- 10 normalized tables shared across all 5 verification substrates:
  ``entrypoints``, ``symbols``, ``call_edges``, ``dataflow_edges``,
  ``state_mutations``, ``trust_boundaries``, ``authz_predicates``,
  ``external_sinks``, ``dependencies``, ``config_grants``.
- Strict referential integrity validator rejecting orphan ``symbol_id`` foreign
  keys (:class:`OrphanSymbolError`).
- Deterministic Apache Parquet v1 exporter (:meth:`FactBundle.export_parquet`)
  and Soufflé TSV ``.facts`` exporter (:meth:`FactBundle.export_souffle_tsv`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from audit_core.facts.parquet_io import ColumnSpec, read_parquet, write_parquet

FACTS_SCHEMA_VERSION = "basanos.facts-v1"

#: Canonical 10-table schema in deterministic order.
TABLE_SCHEMAS: dict[str, tuple[ColumnSpec, ...]] = {
    "entrypoints": (
        ColumnSpec("entrypoint_id", "string"),
        ColumnSpec("symbol_id", "string"),
        ColumnSpec("substrate", "string"),
        ColumnSpec("kind", "string"),
        ColumnSpec("protocol", "string"),
        ColumnSpec("route_or_selector", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
        ColumnSpec("visibility", "string"),
        ColumnSpec("auth_required", "bool"),
    ),
    "symbols": (
        ColumnSpec("symbol_id", "string"),
        ColumnSpec("substrate", "string"),
        ColumnSpec("name", "string"),
        ColumnSpec("qualified_name", "string"),
        ColumnSpec("kind", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line_start", "int64"),
        ColumnSpec("line_end", "int64"),
        ColumnSpec("signature", "string"),
        ColumnSpec("visibility", "string"),
        ColumnSpec("is_unsafe", "bool"),
    ),
    "call_edges": (
        ColumnSpec("edge_id", "string"),
        ColumnSpec("caller_symbol_id", "string"),
        ColumnSpec("callee_symbol_id", "string"),
        ColumnSpec("callee_name", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
        ColumnSpec("call_kind", "string"),
    ),
    "dataflow_edges": (
        ColumnSpec("edge_id", "string"),
        ColumnSpec("src_symbol_id", "string"),
        ColumnSpec("dst_symbol_id", "string"),
        ColumnSpec("variable", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
        ColumnSpec("taint_kind", "string"),
    ),
    "state_mutations": (
        ColumnSpec("mutation_id", "string"),
        ColumnSpec("symbol_id", "string"),
        ColumnSpec("target_resource", "string"),
        ColumnSpec("slot_or_table", "string"),
        ColumnSpec("mutation_kind", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
    ),
    "trust_boundaries": (
        ColumnSpec("boundary_id", "string"),
        ColumnSpec("symbol_id", "string"),
        ColumnSpec("src_zone", "string"),
        ColumnSpec("dst_zone", "string"),
        ColumnSpec("mechanism", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
    ),
    "authz_predicates": (
        ColumnSpec("predicate_id", "string"),
        ColumnSpec("symbol_id", "string"),
        ColumnSpec("predicate_kind", "string"),
        ColumnSpec("expression", "string"),
        ColumnSpec("enforcer", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
    ),
    "external_sinks": (
        ColumnSpec("sink_id", "string"),
        ColumnSpec("symbol_id", "string"),
        ColumnSpec("sink_kind", "string"),
        ColumnSpec("target", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
    ),
    "dependencies": (
        ColumnSpec("dep_id", "string"),
        ColumnSpec("name", "string"),
        ColumnSpec("version", "string"),
        ColumnSpec("ecosystem", "string"),
        ColumnSpec("purl", "string"),
        ColumnSpec("lockfile", "string"),
        ColumnSpec("checksum", "string"),
        ColumnSpec("direct", "bool"),
    ),
    "config_grants": (
        ColumnSpec("grant_id", "string"),
        ColumnSpec("resource_kind", "string"),
        ColumnSpec("resource_name", "string"),
        ColumnSpec("grant_type", "string"),
        ColumnSpec("value", "string"),
        ColumnSpec("risk_flag", "string"),
        ColumnSpec("file", "string"),
        ColumnSpec("line", "int64"),
    ),
}

TABLE_NAMES: tuple[str, ...] = tuple(TABLE_SCHEMAS.keys())

#: Foreign keys into ``symbols.symbol_id``.
#: ``required`` columns must always reference an existing symbol_id;
#: ``optional`` columns must reference an existing symbol_id whenever non-empty.
_REQUIRED_SYMBOL_FKS: dict[str, tuple[str, ...]] = {
    "entrypoints": ("symbol_id",),
    "call_edges": ("caller_symbol_id",),
    "dataflow_edges": ("src_symbol_id", "dst_symbol_id"),
    "state_mutations": ("symbol_id",),
    "authz_predicates": ("symbol_id",),
    "external_sinks": ("symbol_id",),
}

_OPTIONAL_SYMBOL_FKS: dict[str, tuple[str, ...]] = {
    "call_edges": ("callee_symbol_id",),
    "trust_boundaries": ("symbol_id",),
}


class FactSchemaError(ValueError):
    """Raised when a ``basanos.facts-v1`` table violates schema constraints."""


class OrphanSymbolError(FactSchemaError):
    """Raised when a row references a ``symbol_id`` absent from ``symbols``."""


def _default_for_type(logical_type: str) -> Any:
    if logical_type == "string":
        return ""
    if logical_type in ("int64", "int32"):
        return 0
    if logical_type == "float64":
        return 0.0
    if logical_type == "bool":
        return False
    return ""


def _coerce_row(table: str, row: Mapping[str, Any]) -> dict[str, Any]:
    if table not in TABLE_SCHEMAS:
        raise FactSchemaError(f"unknown facts table: {table!r}")
    specs = TABLE_SCHEMAS[table]
    allowed = {s.name for s in specs}
    extra = set(row.keys()) - allowed
    if extra:
        raise FactSchemaError(
            f"table {table!r} received unknown column(s): {', '.join(sorted(extra))}"
        )
    out: dict[str, Any] = {}
    for spec in specs:
        val = row.get(spec.name)
        if val is None:
            out[spec.name] = _default_for_type(spec.logical_type)
        elif spec.logical_type == "string":
            out[spec.name] = str(val)
        elif spec.logical_type in ("int64", "int32"):
            if isinstance(val, bool):
                raise FactSchemaError(
                    f"table {table!r} column {spec.name!r} expects integer, got bool"
                )
            out[spec.name] = int(val)
        elif spec.logical_type == "float64":
            out[spec.name] = float(val)
        elif spec.logical_type == "bool":
            out[spec.name] = bool(val)
    return out


def _escape_tsv_cell(value: Any) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    text = str(value)
    return text.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


def _sort_key(table: str, row: Mapping[str, Any]) -> tuple[Any, ...]:
    return tuple(row[s.name] for s in TABLE_SCHEMAS[table])


@dataclass
class FactBundle:
    """In-memory container for all 10 ``basanos.facts-v1`` tables."""

    schema_version: str = FACTS_SCHEMA_VERSION
    tables: dict[str, list[dict[str, Any]]] = field(
        default_factory=lambda: {name: [] for name in TABLE_NAMES}
    )

    def __post_init__(self) -> None:
        for name in TABLE_NAMES:
            self.tables.setdefault(name, [])

    def add(self, table: str, row: Mapping[str, Any]) -> None:
        """Append one validated row to *table*."""
        self.tables[table].append(_coerce_row(table, row))

    def extend(self, table: str, rows: Sequence[Mapping[str, Any]]) -> None:
        for row in rows:
            self.add(table, row)

    def rows(self, table: str) -> list[dict[str, Any]]:
        if table not in TABLE_SCHEMAS:
            raise FactSchemaError(f"unknown facts table: {table!r}")
        return list(self.tables[table])

    def merge(self, other: FactBundle) -> FactBundle:
        """Return a new :class:`FactBundle` merging *self* and *other* deterministically."""
        merged = FactBundle()
        for name in TABLE_NAMES:
            seen: set[tuple[Any, ...]] = set()
            combined: list[dict[str, Any]] = []
            for row in (*self.tables[name], *other.tables[name]):
                coerced = _coerce_row(name, row)
                key = _sort_key(name, coerced)
                if key not in seen:
                    seen.add(key)
                    combined.append(coerced)
            combined.sort(key=lambda r, t=name: _sort_key(t, r))  # type: ignore[misc]
            merged.tables[name] = combined
        return merged

    def validate(self) -> None:
        """Validate schema conformity and reject any orphan ``symbol_id`` foreign keys."""
        if self.schema_version != FACTS_SCHEMA_VERSION:
            raise FactSchemaError(
                f"unsupported facts schema version: {self.schema_version!r} "
                f"(expected {FACTS_SCHEMA_VERSION!r})"
            )
        unknown_tables = set(self.tables.keys()) - set(TABLE_NAMES)
        if unknown_tables:
            raise FactSchemaError(
                f"unknown tables in FactBundle: {', '.join(sorted(unknown_tables))}"
            )
        # Re-coerce all rows to catch in-place mutations and collect symbol IDs
        symbol_ids: set[str] = set()
        for idx, sym in enumerate(self.tables["symbols"]):
            coerced = _coerce_row("symbols", sym)
            sid = coerced["symbol_id"]
            if not sid:
                raise FactSchemaError(f"symbols[{idx}] has empty symbol_id")
            symbol_ids.add(sid)

        for table in TABLE_NAMES:
            req_fks = _REQUIRED_SYMBOL_FKS.get(table, ())
            opt_fks = _OPTIONAL_SYMBOL_FKS.get(table, ())
            for idx, row in enumerate(self.tables[table]):
                coerced = _coerce_row(table, row)
                for col in req_fks:
                    ref = coerced[col]
                    if not ref or ref not in symbol_ids:
                        raise OrphanSymbolError(
                            f"{table}[{idx}].{col}={ref!r} does not exist in symbols"
                        )
                for col in opt_fks:
                    ref = coerced[col]
                    if ref and ref not in symbol_ids:
                        raise OrphanSymbolError(
                            f"{table}[{idx}].{col}={ref!r} does not exist in symbols"
                        )

    def sorted_rows(self, table: str) -> list[dict[str, Any]]:
        coerced = [_coerce_row(table, r) for r in self.tables[table]]
        coerced.sort(key=lambda r: _sort_key(table, r))
        return coerced

    def export_parquet(self, out_dir: Path) -> dict[str, Path]:
        """Validate and export all 10 tables as deterministic ``*.parquet`` files."""
        self.validate()
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        written: dict[str, Path] = {}
        for name in TABLE_NAMES:
            dest = out_dir / f"{name}.parquet"
            write_parquet(dest, TABLE_SCHEMAS[name], self.sorted_rows(name))
            written[name] = dest
        return written

    def export_souffle_tsv(self, out_dir: Path) -> dict[str, Path]:
        """Validate and export all 10 tables as deterministic Soufflé ``*.facts`` TSV files."""
        self.validate()
        out_dir = Path(out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        written: dict[str, Path] = {}
        for name in TABLE_NAMES:
            dest = out_dir / f"{name}.facts"
            specs = TABLE_SCHEMAS[name]
            lines = [
                "\t".join(_escape_tsv_cell(row[s.name]) for s in specs)
                for row in self.sorted_rows(name)
            ]
            content = ("\n".join(lines) + "\n") if lines else ""
            dest.write_text(content, encoding="utf-8")
            written[name] = dest
        return written

    @classmethod
    def load_parquet(cls, in_dir: Path) -> FactBundle:
        """Load a 10-table :class:`FactBundle` back from Parquet files in *in_dir*."""
        in_dir = Path(in_dir)
        bundle = cls()
        for name in TABLE_NAMES:
            path = in_dir / f"{name}.parquet"
            if path.is_file():
                _, rows = read_parquet(path)
                bundle.extend(name, rows)
        bundle.validate()
        return bundle

    def summary(self) -> dict[str, int]:
        return {name: len(self.tables[name]) for name in TABLE_NAMES}
