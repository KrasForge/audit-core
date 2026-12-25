"""Deterministic pure-Python Apache Parquet v1 reader & writer.

Produces spec-compliant Apache Parquet v1 files (``PAR1`` header/footer,
Thrift Compact Protocol ``FileMetaData`` & ``PageHeader``, PLAIN uncompressed
column chunks) with zero third-party binary dependencies so ``basanos.facts-v1``,
``dependencies.parquet``, and ``traces.parquet`` work identically in air-gapped
environments without ``pyarrow`` while remaining readable by DuckDB, PyArrow,
Polars, and Spark.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PARQUET_MAGIC = b"PAR1"

# Parquet physical types (parquet.thrift enum Type)
PTYPE_BOOLEAN = 0
PTYPE_INT32 = 1
PTYPE_INT64 = 2
PTYPE_DOUBLE = 5
PTYPE_BYTE_ARRAY = 6

# ConvertedType
CONVERTED_UTF8 = 0

# FieldRepetitionType
REP_REQUIRED = 0

# Encoding / Compression / PageType
ENC_PLAIN = 0
ENC_RLE = 3
CODEC_UNCOMPRESSED = 0
PAGE_DATA = 0

# Thrift Compact Protocol wire types
_CT_STOP = 0
_CT_I32 = 5
_CT_I64 = 6
_CT_BINARY = 8
_CT_LIST = 9
_CT_STRUCT = 12

#: Supported logical column types for basanos tables.
LOGICAL_TO_PHYSICAL: dict[str, tuple[int, int | None]] = {
    "string": (PTYPE_BYTE_ARRAY, CONVERTED_UTF8),
    "int64": (PTYPE_INT64, None),
    "int32": (PTYPE_INT32, None),
    "float64": (PTYPE_DOUBLE, None),
    "bool": (PTYPE_BOOLEAN, None),
}


@dataclass(frozen=True, slots=True)
class ColumnSpec:
    """One column in a Parquet table schema."""

    name: str
    logical_type: str = "string"  # string | int64 | int32 | float64 | bool

    def physical_type(self) -> tuple[int, int | None]:
        if self.logical_type not in LOGICAL_TO_PHYSICAL:
            raise ValueError(f"unsupported parquet logical_type: {self.logical_type!r}")
        return LOGICAL_TO_PHYSICAL[self.logical_type]


# ── Thrift Compact Protocol Encoder ──────────────────────────────────────────


def _encode_varint(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"varint must be non-negative, got {n}")
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _zigzag32(n: int) -> int:
    return ((n << 1) ^ (n >> 31)) & 0xFFFFFFFF


def _zigzag64(n: int) -> int:
    return ((n << 1) ^ (n >> 63)) & 0xFFFFFFFFFFFFFFFF


class _CompactWriter:
    """Minimal Thrift Compact Protocol serializer."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._last_field: list[int] = [0]

    def getvalue(self) -> bytes:
        return bytes(self._buf)

    def _field_header(self, field_id: int, wire_type: int) -> None:
        delta = field_id - self._last_field[-1]
        if 0 < delta <= 15:
            self._buf.append((delta << 4) | wire_type)
        else:
            self._buf.append(wire_type)
            self._buf.extend(_encode_varint(_zigzag32(field_id)))
        self._last_field[-1] = field_id

    def write_i32(self, field_id: int, value: int) -> None:
        self._field_header(field_id, _CT_I32)
        self._buf.extend(_encode_varint(_zigzag32(value)))

    def write_i64(self, field_id: int, value: int) -> None:
        self._field_header(field_id, _CT_I64)
        self._buf.extend(_encode_varint(_zigzag64(value)))

    def write_string(self, field_id: int, value: str) -> None:
        raw = value.encode("utf-8")
        self._field_header(field_id, _CT_BINARY)
        self._buf.extend(_encode_varint(len(raw)))
        self._buf.extend(raw)

    def write_struct_begin(self, field_id: int) -> None:
        self._field_header(field_id, _CT_STRUCT)
        self._last_field.append(0)

    def write_struct_end(self) -> None:
        self._buf.append(_CT_STOP)
        self._last_field.pop()

    def write_list_begin(self, field_id: int, elem_type: int, size: int) -> None:
        self._field_header(field_id, _CT_LIST)
        if size < 15:
            self._buf.append((size << 4) | elem_type)
        else:
            self._buf.append(0xF0 | elem_type)
            self._buf.extend(_encode_varint(size))

    def write_raw_i32(self, value: int) -> None:
        self._buf.extend(_encode_varint(_zigzag32(value)))

    def write_raw_string(self, value: str) -> None:
        raw = value.encode("utf-8")
        self._buf.extend(_encode_varint(len(raw)))
        self._buf.extend(raw)

    def push_struct(self) -> None:
        self._last_field.append(0)

    def pop_struct(self) -> None:
        self._buf.append(_CT_STOP)
        self._last_field.pop()

    def finish(self) -> bytes:
        self._buf.append(_CT_STOP)
        return bytes(self._buf)


# ── Thrift Compact Protocol Decoder ──────────────────────────────────────────


class _CompactReader:
    """Minimal Thrift Compact Protocol deserializer for Parquet metadata."""

    def __init__(self, data: bytes, pos: int = 0) -> None:
        self._data = data
        self.pos = pos

    def _read_byte(self) -> int:
        b = self._data[self.pos]
        self.pos += 1
        return b

    def read_varint(self) -> int:
        shift = 0
        result = 0
        while True:
            b = self._read_byte()
            result |= (b & 0x7F) << shift
            if not (b & 0x80):
                return result
            shift += 7

    def read_i32(self) -> int:
        n = self.read_varint()
        return (n >> 1) ^ -(n & 1)

    def read_i64(self) -> int:
        n = self.read_varint()
        return (n >> 1) ^ -(n & 1)

    def read_binary(self) -> bytes:
        length = self.read_varint()
        out = self._data[self.pos : self.pos + length]
        self.pos += length
        return out

    def read_string(self) -> str:
        return self.read_binary().decode("utf-8")

    def read_list_header(self) -> tuple[int, int]:
        b = self._read_byte()
        elem_type = b & 0x0F
        size = (b >> 4) & 0x0F
        if size == 15:
            size = self.read_varint()
        return elem_type, size

    def skip(self, wire_type: int) -> None:
        if wire_type in (1, 2):
            return
        if wire_type == 3:
            self.pos += 1
        elif wire_type in (4, 5):
            self.read_i32()
        elif wire_type == 6:
            self.read_i64()
        elif wire_type == 7:
            self.pos += 8
        elif wire_type == 8:
            self.read_binary()
        elif wire_type == 9 or wire_type == 10:
            elem_type, size = self.read_list_header()
            for _ in range(size):
                self.skip(elem_type)
        elif wire_type == 11:
            size = self.read_varint()
            if size > 0:
                kv = self._read_byte()
                kt, vt = (kv >> 4) & 0x0F, kv & 0x0F
                for _ in range(size):
                    self.skip(kt)
                    self.skip(vt)
        elif wire_type == 12:
            self.read_struct()
        else:
            raise ValueError(f"unknown Thrift compact wire type: {wire_type}")

    def read_struct(self) -> dict[int, Any]:
        fields: dict[int, Any] = {}
        last_id = 0
        while True:
            b = self._read_byte()
            if b == _CT_STOP:
                break
            delta = (b >> 4) & 0x0F
            wire_type = b & 0x0F
            field_id = last_id + delta if delta else self.read_i32()
            last_id = field_id
            fields[field_id] = self._read_value(wire_type)
        return fields

    def _read_value(self, wire_type: int) -> Any:
        if wire_type == 1:
            return True
        if wire_type == 2:
            return False
        if wire_type == 3:
            return self._read_byte()
        if wire_type in (4, 5):
            return self.read_i32()
        if wire_type == 6:
            return self.read_i64()
        if wire_type == 7:
            val = struct.unpack("<d", self._data[self.pos : self.pos + 8])[0]
            self.pos += 8
            return val
        if wire_type == 8:
            return self.read_binary()
        if wire_type in (9, 10):
            elem_type, size = self.read_list_header()
            return [self._read_value(elem_type) for _ in range(size)]
        if wire_type == 12:
            return self.read_struct()
        self.skip(wire_type)
        return None


# ── PLAIN Column Encoding / Decoding ─────────────────────────────────────────


def _encode_plain_column(spec: ColumnSpec, values: Sequence[Any]) -> bytes:
    ptype, _ = spec.physical_type()
    buf = bytearray()
    if ptype == PTYPE_BYTE_ARRAY:
        for v in values:
            s = "" if v is None else str(v)
            raw = s.encode("utf-8")
            buf.extend(struct.pack("<I", len(raw)))
            buf.extend(raw)
    elif ptype == PTYPE_INT64:
        for v in values:
            buf.extend(struct.pack("<q", int(v or 0)))
    elif ptype == PTYPE_INT32:
        for v in values:
            buf.extend(struct.pack("<i", int(v or 0)))
    elif ptype == PTYPE_DOUBLE:
        for v in values:
            buf.extend(struct.pack("<d", float(v or 0.0)))
    elif ptype == PTYPE_BOOLEAN:
        cur = 0
        bit = 0
        for v in values:
            if bool(v):
                cur |= 1 << bit
            bit += 1
            if bit == 8:
                buf.append(cur)
                cur = 0
                bit = 0
        if bit > 0:
            buf.append(cur)
    else:
        raise ValueError(f"unsupported physical type: {ptype}")
    return bytes(buf)


def _decode_plain_column(
    ptype: int, converted: int | None, data: bytes, num_values: int
) -> list[Any]:
    out: list[Any] = []
    pos = 0
    if ptype == PTYPE_BYTE_ARRAY:
        for _ in range(num_values):
            (length,) = struct.unpack("<I", data[pos : pos + 4])
            pos += 4
            raw = data[pos : pos + length]
            pos += length
            out.append(raw.decode("utf-8") if converted == CONVERTED_UTF8 else raw)
    elif ptype == PTYPE_INT64:
        for _ in range(num_values):
            (v,) = struct.unpack("<q", data[pos : pos + 8])
            pos += 8
            out.append(v)
    elif ptype == PTYPE_INT32:
        for _ in range(num_values):
            (v,) = struct.unpack("<i", data[pos : pos + 4])
            pos += 4
            out.append(v)
    elif ptype == PTYPE_DOUBLE:
        for _ in range(num_values):
            (v,) = struct.unpack("<d", data[pos : pos + 8])
            pos += 8
            out.append(v)
    elif ptype == PTYPE_BOOLEAN:
        for i in range(num_values):
            byte = data[i // 8]
            out.append(bool((byte >> (i % 8)) & 1))
    else:
        raise ValueError(f"unsupported physical type: {ptype}")
    return out


def _encode_data_page_header(num_values: int, payload_size: int) -> bytes:
    w = _CompactWriter()
    w.write_i32(1, PAGE_DATA)
    w.write_i32(2, payload_size)
    w.write_i32(3, payload_size)
    w.write_struct_begin(5)  # data_page_header
    w.write_i32(1, num_values)
    w.write_i32(2, ENC_PLAIN)
    w.write_i32(3, ENC_RLE)
    w.write_i32(4, ENC_RLE)
    w.write_struct_end()
    return w.finish()


def write_parquet(
    path: Path,
    columns: Sequence[ColumnSpec],
    rows: Sequence[Mapping[str, Any]],
    *,
    created_by: str = "basanos-parquet-v1",
) -> Path:
    """Write *rows* to a deterministic Apache Parquet v1 file at *path*."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    num_rows = len(rows)

    out = bytearray(PARQUET_MAGIC)
    chunk_meta: list[tuple[ColumnSpec, int, int, int]] = []  # (spec, offset, total_size, ptype)

    if num_rows > 0:
        for spec in columns:
            col_values = [r.get(spec.name) for r in rows]
            payload = _encode_plain_column(spec, col_values)
            header = _encode_data_page_header(num_rows, len(payload))
            offset = len(out)
            out.extend(header)
            out.extend(payload)
            ptype, _ = spec.physical_type()
            chunk_meta.append((spec, offset, len(header) + len(payload), ptype))

    # Build Thrift FileMetaData
    fm = _CompactWriter()
    fm.write_i32(1, 1)  # version = 1
    # 2: list<SchemaElement> schema (root + one per column)
    fm.write_list_begin(2, _CT_STRUCT, 1 + len(columns))
    # Root SchemaElement
    fm.push_struct()
    fm.write_string(4, "schema")
    fm.write_i32(5, len(columns))
    fm.pop_struct()
    # Leaf SchemaElements
    for spec in columns:
        ptype, converted = spec.physical_type()
        fm.push_struct()
        fm.write_i32(1, ptype)
        fm.write_i32(3, REP_REQUIRED)
        fm.write_string(4, spec.name)
        if converted is not None:
            fm.write_i32(6, converted)
        fm.pop_struct()

    fm.write_i64(3, num_rows)  # num_rows

    # 4: list<RowGroup> row_groups
    if num_rows > 0:
        fm.write_list_begin(4, _CT_STRUCT, 1)
        fm.push_struct()
        # 1: list<ColumnChunk> columns
        fm.write_list_begin(1, _CT_STRUCT, len(chunk_meta))
        total_byte_size = 0
        for spec, offset, total_size, ptype in chunk_meta:
            total_byte_size += total_size
            fm.push_struct()
            fm.write_i64(2, offset)  # file_offset
            fm.write_struct_begin(3)  # ColumnMetaData
            fm.write_i32(1, ptype)
            fm.write_list_begin(2, _CT_I32, 1)
            fm.write_raw_i32(ENC_PLAIN)
            fm.write_list_begin(3, _CT_BINARY, 1)
            fm.write_raw_string(spec.name)
            fm.write_i32(4, CODEC_UNCOMPRESSED)
            fm.write_i64(5, num_rows)
            fm.write_i64(6, total_size)
            fm.write_i64(7, total_size)
            fm.write_i64(9, offset)  # data_page_offset
            fm.write_struct_end()
            fm.pop_struct()
        fm.write_i64(2, total_byte_size)
        fm.write_i64(3, num_rows)
        fm.pop_struct()
    else:
        fm.write_list_begin(4, _CT_STRUCT, 0)

    fm.write_string(6, created_by)
    footer_bytes = fm.finish()

    out.extend(footer_bytes)
    out.extend(struct.pack("<I", len(footer_bytes)))
    out.extend(PARQUET_MAGIC)
    path.write_bytes(bytes(out))
    return path


def read_parquet(path: Path) -> tuple[list[ColumnSpec], list[dict[str, Any]]]:
    """Read a Parquet v1 file written by :func:`write_parquet` back into rows."""
    raw = Path(path).read_bytes()
    if len(raw) < 12 or raw[:4] != PARQUET_MAGIC or raw[-4:] != PARQUET_MAGIC:
        raise ValueError(f"{path} is not a valid Parquet file (missing PAR1 magic)")
    (footer_len,) = struct.unpack("<I", raw[-8:-4])
    footer_start = len(raw) - 8 - footer_len
    if footer_start < 4:
        raise ValueError(f"{path} has invalid Parquet footer length {footer_len}")
    meta = _CompactReader(raw, footer_start).read_struct()

    schema_elems = meta.get(2) or []
    columns: list[ColumnSpec] = []
    col_types: dict[str, tuple[int, int | None]] = {}
    rev_map = {v: k for k, v in LOGICAL_TO_PHYSICAL.items()}
    for elem in schema_elems[1:]:  # skip root
        name = elem[4].decode("utf-8") if isinstance(elem[4], bytes) else str(elem[4])
        ptype = int(elem[1])
        converted = int(elem[6]) if 6 in elem else None
        logical = rev_map.get((ptype, converted), "string")
        columns.append(ColumnSpec(name=name, logical_type=logical))
        col_types[name] = (ptype, converted)

    num_rows = int(meta.get(3) or 0)
    if num_rows == 0:
        return columns, []

    rows: list[dict[str, Any]] = [{} for _ in range(num_rows)]
    for rg in meta.get(4) or []:
        for chunk in rg.get(1) or []:
            cm = chunk.get(3) or {}
            path_in_schema = cm.get(3) or []
            col_name = (
                path_in_schema[0].decode("utf-8")
                if isinstance(path_in_schema[0], bytes)
                else str(path_in_schema[0])
            )
            data_page_offset = int(cm.get(9, chunk.get(2, 0)))
            reader = _CompactReader(raw, data_page_offset)
            page_hdr = reader.read_struct()
            payload_size = int(page_hdr[3])
            dph = page_hdr.get(5) or {}
            n_vals = int(dph.get(1, num_rows))
            payload = raw[reader.pos : reader.pos + payload_size]
            ptype, converted = col_types[col_name]
            decoded = _decode_plain_column(ptype, converted, payload, n_vals)
            for idx, val in enumerate(decoded):
                rows[idx][col_name] = val
    return columns, rows
