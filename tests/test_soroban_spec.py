"""Tests for the Soroban contract-spec (wasm contractspecv0) parser (#1697).

Builds a real ScSpec v0 XDR payload with a minimal encoder, wraps it in a
minimal wasm custom section, and asserts the parser recovers the interface.
"""

from __future__ import annotations

import struct

from audit_core.soroban import spec as S


# ── minimal XDR encoders (mirror the wire format the parser reads) ───────────
def _xstr(s: str) -> bytes:
    b = s.encode()
    return struct.pack(">I", len(b)) + b + b"\x00" * ((4 - len(b) % 4) % 4)


def _u32(n: int) -> bytes:
    return struct.pack(">I", n)


def _typ(name: str) -> bytes:
    prim = {v: k for k, v in S._PRIMITIVE.items()}
    if name in prim:
        return _u32(prim[name])
    if name.startswith("vec<"):
        return _u32(S._VEC) + _typ(name[4:-1])
    return _u32(S._UDT) + _xstr(name)  # udt by name


def _fn(name: str, inputs: list[tuple[str, str]], output: str) -> bytes:
    out = _u32(S._FUNCTION_V0) + _xstr("") + _xstr(name) + _u32(len(inputs))
    for iname, itype in inputs:
        out += _xstr("") + _xstr(iname) + _typ(itype)
    out += _u32(1) + _typ(output)
    return out


def _struct(name: str, fields: list[tuple[str, str]]) -> bytes:
    out = _u32(S._UDT_STRUCT_V0) + _xstr("") + _xstr("") + _xstr(name) + _u32(len(fields))
    for fname, ftype in fields:
        out += _xstr("") + _xstr(fname) + _typ(ftype)
    return out


def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        out.append(byte | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _wasm_with_spec(payload: bytes) -> bytes:
    # custom section: id 0, size (uleb), name-len (uleb) + name + payload
    name = S._SPEC_SECTION.encode()
    body = _uleb(len(name)) + name + payload
    return b"\x00asm" + struct.pack("<I", 1) + b"\x00" + _uleb(len(body)) + body


def _spec_payload() -> bytes:
    return (
        _fn("deposit", [("amount", "u64"), ("from", "address")], "void")
        + _fn("balance", [("id", "address")], "i128")
        + _struct("Position", [("shares", "u128"), ("owner", "address")])
    )


class TestParseSpec:
    def test_recovers_functions(self):
        spec = S.parse_spec(_spec_payload())
        names = {f.name for f in spec.functions}
        assert names == {"deposit", "balance"}
        deposit = next(f for f in spec.functions if f.name == "deposit")
        assert [(i.name, i.type) for i in deposit.inputs] == [
            ("amount", "u64"), ("from", "address")]
        balance = next(f for f in spec.functions if f.name == "balance")
        assert balance.output == "i128"

    def test_recovers_udt(self):
        spec = S.parse_spec(_spec_payload())
        assert len(spec.udts) == 1
        assert spec.udts[0].kind == "struct" and spec.udts[0].name == "Position"
        assert spec.udts[0].cases == ["shares", "owner"]

    def test_truncated_payload_degrades(self):
        spec = S.parse_spec(_spec_payload()[:9])
        assert isinstance(spec, S.ContractSpec)  # no crash

    def test_vec_and_udt_types(self):
        payload = _fn("push", [("items", "vec<u32>"), ("pos", "Position")], "void")
        spec = S.parse_spec(payload)
        assert spec.functions[0].inputs[0].type == "vec<u32>"
        assert spec.functions[0].inputs[1].type == "Position"


class TestExtractAndLoad:
    def test_extract_custom_section(self):
        wasm = _wasm_with_spec(_spec_payload())
        payload = S.extract_contractspec(wasm)
        assert payload == _spec_payload()

    def test_extract_non_wasm(self):
        assert S.extract_contractspec(b"not a wasm file") is None

    def test_extract_no_spec_section(self):
        wasm = b"\x00asm" + struct.pack("<I", 1)  # header only
        assert S.extract_contractspec(wasm) is None

    def test_load_spec_from_wasm(self, tmp_path):
        w = tmp_path / "c.wasm"
        w.write_bytes(_wasm_with_spec(_spec_payload()))
        spec = S.load_spec(tmp_path, w)
        assert spec is not None and len(spec.functions) == 2

    def test_load_spec_absent(self, tmp_path):
        assert S.load_spec(tmp_path) is None


def test_cli_writes_spec_json(tmp_path, monkeypatch):
    import sys

    from audit_core.cli import main

    prog = tmp_path / "p"
    prog.mkdir()
    (prog / "c.wasm").write_bytes(_wasm_with_spec(_spec_payload()))
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "soroban-spec", str(prog), "--output-dir", str(out)],
    )
    main()
    spec_file = out / "soroban" / "spec.json"
    assert spec_file.is_file()
    import json
    data = json.loads(spec_file.read_text())
    assert {f["name"] for f in data["functions"]} == {"deposit", "balance"}
