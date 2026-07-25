"""Phase 3 - Encoding and assembly-safety pass.

Two subtle bugs: hashing several dynamic values with abi.encodePacked (the packed
form is ambiguous, so different inputs can collide and defeat signature or Merkle
checks) and gating on code size to block contracts (bypassable from a caller's
constructor, where code size is still zero). Source-level pass, folds into
triage.

Also carries the EIP-712 struct-hashing sub-detections (taxonomy 9.13–9.15), which
map to the ``signature-replay`` bug class: a ``TYPEHASH`` string whose fields don't
match the struct / the ``abi.encode`` data (9.13), a dynamic / array / nested-struct
member encoded raw instead of ``keccak256``-hashed (9.14), and a cached
``DOMAIN_SEPARATOR`` that is never rebuilt when ``block.chainid`` changes (9.15).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# Definition headers whose bodies the collision scan visits: functions plus
# constructors and modifiers — an `abi.encodePacked` hash can live in any of
# them, not only a named `function`.
_FUNC_RE = re.compile(r"\b(?:function\s+\w+|constructor|modifier\s+\w+)\b")
_KECCAK_PACKED_RE = re.compile(r"keccak256\s*\(\s*abi\.encodePacked\s*\(")
# Dynamic-typed parameters: string / bytes (not bytesNN) / arrays.
_STR_BYTES_PARAM_RE = re.compile(
    r"\b(?:string|bytes)\b(?!\d)\s*(?:memory|calldata|storage)?\s+(\w+)")
_ARRAY_PARAM_RE = re.compile(r"\b\w+\s*\[\s*\]\s*(?:memory|calldata|storage)?\s+(\w+)")
# A trailing index expression — `_accounts[i]`, `balances[msg.sender]`. Anchored
# at the end so it is the *read* that is indexed, not a type name. (#2631)
_INDEX_TAIL_RE = re.compile(r"\[[^\]]*\]\s*$")
# Dynamic-typed declarations at file scope (state variables) and inside a body
# (locals), which the parameter-only `dynamic` set missed — so packing two whole
# state arrays, the real collision, went unreported. A declaration is
# distinguished from a parameter by its terminating `=` or `;`. (#2631)
_DECL_MODIFIERS = (
    r"(?:\s+(?:public|internal|private|constant|immutable"
    r"|memory|calldata|storage|override))*")
_STATE_STR_BYTES_RE = re.compile(
    r"\b(?:string|bytes)\b(?!\d)" + _DECL_MODIFIERS + r"\s+(\w+)\s*(?:=|;)")
_STATE_ARRAY_RE = re.compile(
    r"\b\w+\s*\[\s*\]" + _DECL_MODIFIERS + r"\s+(\w+)\s*(?:=|;)")
_CODESIZE_RE = re.compile(r"\bextcodesize\s*\(|\.\s*code\s*\.\s*length|\bisContract\s*\(")
# The *blocking* sense of a code-size guard — the only sense that is a bypassable
# EOA gate. A code-size expression compared for emptiness (`== 0`, `<= 0`, `< 1`)
# or a negated `isContract` rejects contracts; the opposite direction
# (`> 0`, `!= 0`, `>= 1`, a bare `isContract`) is a code-*existence* check — the
# exact remediation `codeless_call_scan` prescribes — and reporting it told an
# auditor the recommended fix was itself a vulnerability. (#2628)
_CODESIZE_EXPR = r"(?:\bextcodesize\s*\([^)]*\)|\.\s*code\s*\.\s*length)"
_CODESIZE_BLOCKS_RE = re.compile(
    _CODESIZE_EXPR + r"\s*(?:==|<=)\s*0"
    + r"|" + _CODESIZE_EXPR + r"\s*<\s*1"
    + r"|0\s*(?:==|>=)\s*(?:\bextcodesize\s*\(|\w+\s*\.\s*code\s*\.\s*length)"
    + r"|!\s*\bisContract\s*\(")
# The size is routinely captured first and compared later — the canonical
# assembly gate is `size := extcodesize(caller())` on one line and
# `require(size == 0)` on the next — so a line-local test alone would lose the
# very shape this detector exists for. (#2628)
_CODESIZE_CAPTURE_RE = re.compile(r"(\w+)\s*(?::=|=)(?!=)\s*[^;]*$")


def _blocks_downstream(text: str, var: str) -> bool:
    """Whether *var* is later compared in the contract-blocking sense. (#2628)"""
    return re.search(
        rf"\b{re.escape(var)}\b\s*(?:==|<=)\s*0"
        rf"|\b{re.escape(var)}\b\s*<\s*1"
        rf"|0\s*(?:==|>=)\s*\b{re.escape(var)}\b"
        rf"|!\s*\b{re.escape(var)}\b",
        text,
    ) is not None


def _codesize_blocks(text: str, line: str, pos: int) -> bool:
    """Whether the code-size read at *pos* on *line* gates *against* contracts.

    Reported only in the blocking sense; a code-existence check in the opposite
    direction is the prescribed remediation, not a finding. (#2628)
    """
    if _CODESIZE_BLOCKS_RE.search(line):
        return True
    cap = _CODESIZE_CAPTURE_RE.match(line.strip()) or _CODESIZE_CAPTURE_RE.search(
        line[:pos])
    return cap is not None and _blocks_downstream(text, cap.group(1))
# A dynamic-typed argument expression: a string literal, a `string` / dynamic
# `bytes` value or cast. A fixed-width bytesNN (bytes32, ...) is NOT dynamic and
# must not count toward a packed-encoding collision. (#1063)
_DYNAMIC_EXPR_RE = re.compile(r'"|\bstring\b|\bbytes\b(?!\d)')
# A `hex"…"` / `hex'…'` byte literal is a fixed-width `bytesN` constant (e.g. the
# 2-byte `hex"1901"` EIP-712 prefix), not a dynamic value — strip it before the
# dynamic-token test so its quote does not miscount as a `string`/`bytes` operand
# in the canonical `abi.encodePacked(hex"1901", domainSeparator, structHash)`.
_HEX_LITERAL_RE = re.compile(r"""\bhex(?:"[0-9a-fA-F_]*"|'[0-9a-fA-F_]*')""")
# A leading function / method call in an argument expression (`getName()`,
# `token.symbol()`): its return type is unknown at the source level, so it may
# pack an ambiguous-width (dynamic) value and must count toward a collision.
_CALL_RE = re.compile(r"([A-Za-z_$][\w$]*)\s*\(")
# Calls that are NOT dynamic: elementary type casts (`address`, `uint256`,
# `bytes32`, ...) and fixed-width builtins (hashes / `ecrecover` / `blockhash`)
# all yield a single fixed-width word, so packing them is unambiguous — keep the
# `bytes32(...)`-cast case quiet the same way `_DYNAMIC_EXPR_RE` does. (#1063)
_FIXED_CALL_RE = re.compile(
    r"(?:address|payable|bool|u?int\d*|bytes\d+"
    r"|keccak256|sha256|ripemd160|ecrecover|blockhash|addmod|mulmod)")

# -- EIP-712 struct hashing (taxonomy 9.13–9.15) ----------------------------
# An EIP-712 type string literal: a type name immediately followed by a
# parenthesised member list, e.g. `Mail(address from,address to,string body)`.
# A leading `\w+(` distinguishes it from a role hash such as `"MINTER_ROLE"`.
_TYPEHASH_LITERAL_RE = re.compile(r'keccak256\s*\(\s*"(\w+\([^"]*\))"\s*\)')
# `bytes32 constant FOO_TYPEHASH = keccak256("Foo(...)")` — const name + string.
_TYPEHASH_ASSIGN_RE = re.compile(
    r'(\w+)\s*=\s*keccak256\s*\(\s*"(\w+\([^"]*\))"\s*\)')
_ABI_ENCODE_RE = re.compile(r"\babi\.encode\s*\(")
_STRUCT_RE = re.compile(r"\bstruct\s+(\w+)\s*\{([^}]*)\}")
# An elementary EIP-712 value type — hashed inline, never keccak-wrapped.
_ELEMENTARY_RE = re.compile(r"(?:address|bool|u?int\d*|bytes\d+)$")
# A named hash helper applied to a member, e.g. `_hashAsset(order.asset)`,
# `hashStruct(...)`, `_hashTypedDataV4(...)`. The canonical OZ / Seaport pattern
# pre-hashes a dynamic / nested member through such a helper (or a cached local)
# rather than an inline `keccak256`, so it must not be flagged as encoded raw.
_HASH_HELPER_RE = re.compile(r"[Hh]ash\w*\s*\(")
# A cached domain separator declared `immutable` (name follows the keyword).
_IMMUTABLE_DOMAIN_RE = re.compile(
    r"\bimmutable\b[^;=]{0,48}(?:DOMAIN_SEPARATOR|omainSeparator)")
# A domain separator assigned inside a constructor (cached once).
_DOMAIN_ASSIGN_RE = re.compile(
    r"(?:DOMAIN_SEPARATOR|_domainSeparator|omainSeparator\w*)\s*=\s*keccak256")
# Files that deal with an EIP-712 domain separator at all.
_DOMAIN_SCOPE_RE = re.compile(
    r"DOMAIN_SEPARATOR|domainSeparator|EIP712Domain|hashTypedData", re.IGNORECASE)
# A fork-aware rebuild path: a `block.chainid` comparison, a cached-chain-id
# field, or the OZ `_buildDomainSeparator` / `_domainSeparatorV4` helpers.
_CHAINID_GUARD_RE = re.compile(
    r"block\.chainid\s*(?:==|!=|<|>)|(?:==|!=)\s*block\.chainid"
    r"|_CACHED_CHAIN_ID|_cachedChainId|INITIAL_CHAIN_ID|_initialChainId"
    r"|_buildDomainSeparator|_domainSeparatorV4")
_CONSTRUCTOR_RE = re.compile(r"\bconstructor\s*\(")


@dataclass(frozen=True)
class EncodingIssue:
    """An encoding / assembly exposure."""

    shape: str      # encodepacked-collision | extcodesize-eoa-check
    #                 | eip712-typehash-struct-mismatch (9.13)
    #                 | eip712-dynamic-member-unhashed (9.14)
    #                 | eip712-cached-domain-not-rebuilt (9.15)
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class _Func:
    dynamic: frozenset[str]
    body: str
    start: int      # absolute offset of the definition keyword
    brace: int      # absolute offset of the body's opening `{`


def _match(text: str, open_pos: int, opener: str, closer: str) -> int:
    depth, j = 0, open_pos
    while j < len(text):
        if text[j] == opener:
            depth += 1
        elif text[j] == closer:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return len(text) - 1


def _split_top_level(args: str) -> list[str]:
    out: list[str] = []
    depth, start = 0, 0
    for i, c in enumerate(args):
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(args[start:i].strip())
            start = i + 1
    tail = args[start:].strip()
    if tail:
        out.append(tail)
    return out


def _functions(text: str) -> list[_Func]:
    funcs: list[_Func] = []
    for m in _FUNC_RE.finditer(text):
        paren = text.find("(", m.end())
        brace = text.find("{", m.end())
        # A modifier may omit its parameter list (`modifier x { ... }`); only
        # treat the parenthesised span as params when it precedes the body brace.
        if paren != -1 and (brace == -1 or paren < brace):
            close = _match(text, paren, "(", ")")
            brace = text.find("{", close)
            semi = text.find(";", close)
            params = text[paren + 1:close]
        else:
            semi = text.find(";", m.end())
            params = ""
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        end = _match(text, brace, "{", "}")
        dyn = set(_STR_BYTES_PARAM_RE.findall(params)) | set(
            _ARRAY_PARAM_RE.findall(params))
        funcs.append(_Func(frozenset(dyn), text[brace:end + 1], m.start(), brace))
    return funcs


def _dynamic_arg(arg: str, dynamic: frozenset[str]) -> bool:
    arg = _HEX_LITERAL_RE.sub("", arg)  # fixed-width byte literal, not dynamic
    # Indexing an array or reading a mapping (`_accounts[i]`, `balances[u]`)
    # yields one fixed-width *element*, so it cannot make a packed encoding
    # ambiguous. Treating any argument containing `[` as dynamic reported the
    # canonical Merkle leaf `encodePacked(_accounts[i], _amounts[i])` as a
    # collision, while missing the case that really is one — packing the whole
    # arrays. An element's own type is not knowable at the source level, so the
    # indexed read is withheld rather than guessed. (#2631)
    if _INDEX_TAIL_RE.search(arg):
        return False
    if (_DYNAMIC_EXPR_RE.search(arg) is not None or "[" in arg
            or arg in dynamic):
        return True
    # A call of unknown return type (`getName()`, `token.symbol()`) may pack a
    # dynamic value; an elementary cast / fixed-width builtin (`bytes32(x)`,
    # `keccak256(x)`) is a single fixed word and stays quiet.
    cm = _CALL_RE.search(arg)
    return cm is not None and _FIXED_CALL_RE.fullmatch(cm.group(1)) is None


def _typehash_members(typestring: str) -> tuple[str, list[tuple[str, str]]]:
    """Parse `Name(t1 f1,t2 f2)...` into the primary name and (type, name) members.

    Only the first parenthesised group is the primary type; any trailing groups are
    referenced nested-struct definitions (EIP-712 `encodeType`) and are ignored.
    """
    open_i = typestring.find("(")
    if open_i == -1:
        return typestring, []
    name = typestring[:open_i]
    close_i = _match(typestring, open_i, "(", ")")
    inner = typestring[open_i + 1:close_i].strip()
    if not inner:
        return name, []
    members: list[tuple[str, str]] = []
    for part in _split_top_level(inner):
        toks = part.split()
        if len(toks) >= 2:
            members.append((toks[0], toks[1]))
        elif toks:
            members.append((toks[0], ""))
    return name, members


def _struct_fields(body: str) -> list[tuple[str, str]]:
    """Parse a Solidity struct body into ordered (type, name) fields."""
    fields: list[tuple[str, str]] = []
    for decl in body.split(";"):
        toks = decl.split()
        if len(toks) >= 2 and toks[0] != "mapping":
            fields.append((toks[0], toks[-1]))
    return fields


def _needs_hashing(typ: str) -> bool:
    """True if an EIP-712 member type must be keccak256-hashed before encoding.

    Dynamic (`string` / `bytes`), array (`T[]`) and nested-struct members are
    encoded as the hash of their contents; elementary value types are encoded
    inline.
    """
    if typ.endswith("[]"):
        return True
    if typ in ("string", "bytes"):
        return True
    return _ELEMENTARY_RE.fullmatch(typ) is None


def _enclosing_body(funcs: list[_Func], pos: int) -> str:
    """Body text of the function/modifier/constructor enclosing *pos* (or "").

    Bodies don't overlap, so the first (and only) function whose absolute body
    span ``[brace, brace + len(body))`` contains *pos* is the scope; a position
    outside every body (e.g. a contract-level ``abi.encode`` in a constant
    initialiser) has no local scope and yields an empty string.
    """
    for f in funcs:
        if f.brace <= pos < f.brace + len(f.body):
            return f.body
    return ""


def _member_prehashed(arg: str, scope: str) -> bool:
    """True if *arg* already carries the member's hash rather than a raw value.

    Accepts an inline ``keccak256(...)``, a named hash helper
    (``_hashAsset(...)`` / ``hashStruct(...)`` / ``_hashTypedDataV4(...)``) and a
    bare identifier bound to a hash **inside the enclosing function** — a local
    declared ``bytes32 <ident> = keccak256(...)`` / ``= _hashFoo(...)`` — so the
    canonical ``abi.encode(TYPEHASH, _hashAsset(order.asset), amountHash)`` shape
    is not a false ``eip712-dynamic-member-unhashed`` hit.

    The bytes32-local acceptance is scoped to *scope* (the enclosing function
    body, not the whole file) and requires the local to actually be *assigned* a
    hash: an unrelated ``bytes32`` declaration elsewhere in the file — or a
    same-named ``bytes32`` local in a different function — no longer suppresses a
    genuine raw-member finding (e.g. a ``bytes memory data`` parameter passed
    straight into ``abi.encode``).
    """
    if "keccak256" in arg or _HASH_HELPER_RE.search(arg) is not None:
        return True
    ident = arg.strip()
    return bool(re.fullmatch(r"\w+", ident)) and re.search(
        rf"\bbytes32\b\s+{re.escape(ident)}\s*=\s*"
        r"(?:keccak256|[\w.]*[Hh]ash\w*)\s*\(",
        scope) is not None


def _eip712_issues(path: str, text: str) -> list[EncodingIssue]:
    """Flag EIP-712 typehash/struct-hash mismatches and unhashed members."""
    issues: list[EncodingIssue] = []
    funcs = _functions(text)
    const_map: dict[str, tuple[str, list[tuple[str, str]]]] = {}
    const_pos: dict[str, int] = {}
    for m in _TYPEHASH_ASSIGN_RE.finditer(text):
        const_map[m.group(1)] = _typehash_members(m.group(2))
        const_pos[m.group(1)] = m.start()

    struct_map: dict[str, list[tuple[str, str]]] = {}
    for m in _STRUCT_RE.finditer(text):
        struct_map[m.group(1)] = _struct_fields(m.group(2))

    # 9.13a — a TYPEHASH whose field names/order diverge from the struct it names.
    for cname, (tname, tmembers) in const_map.items():
        sfields = struct_map.get(tname)
        if sfields is None:
            continue
        if [n for _t, n in tmembers] != [n for _t, n in sfields]:
            issues.append(EncodingIssue(
                "eip712-typehash-struct-mismatch", path,
                _line_of(text, const_pos[cname]),
                f"{tname} TYPEHASH", (
                    f"EIP-712 TYPEHASH for `{tname}` lists fields "
                    f"{[n for _t, n in tmembers]} but the struct declares "
                    f"{[n for _t, n in sfields]}; a mismatched or omitted field "
                    "makes a signature approved for one message accept another "
                    "(signature-replay)")))

    # 9.13b / 9.14 — cross-check each abi.encode(TYPEHASH, ...) struct-hash.
    for em in _ABI_ENCODE_RE.finditer(text):
        open_p = text.find("(", em.end() - 1)
        close_p = _match(text, open_p, "(", ")")
        args = _split_top_level(text[open_p + 1:close_p])
        if not args:
            continue
        first = args[0].strip()
        members: list[tuple[str, str]] | None = None
        tname = ""
        if first in const_map:
            tname, members = const_map[first]
        else:
            lit = _TYPEHASH_LITERAL_RE.match(first)
            if lit:
                tname, members = _typehash_members(lit.group(1))
        if members is None:
            continue
        data = args[1:]
        line = _line_of(text, em.start())
        scope = _enclosing_body(funcs, em.start())
        if len(members) != len(data):
            issues.append(EncodingIssue(
                "eip712-typehash-struct-mismatch", path, line,
                "abi.encode(TYPEHASH, ...)", (
                    f"EIP-712 struct-hash for `{tname}` encodes {len(data)} value(s) "
                    f"against a TYPEHASH declaring {len(members)} field(s); a "
                    "field-count divergence makes a signature approved for one "
                    "message accept another (signature-replay)")))
        for i, (typ, fname) in enumerate(members):
            if i < len(data) and _needs_hashing(typ) \
                    and not _member_prehashed(data[i], scope):
                issues.append(EncodingIssue(
                    "eip712-dynamic-member-unhashed", path, line,
                    "abi.encode(TYPEHASH, ...)", (
                        f"EIP-712 member `{typ} {fname}` of `{tname}` is a dynamic / "
                        "array / nested-struct type encoded raw; it must be "
                        "`keccak256`-hashed (nested structs recursively) before "
                        "`abi.encode`, or two inputs share a struct-hash and the "
                        "digest is forgeable (signature-replay)")))
    return issues


def _cached_domain_issue(path: str, text: str) -> EncodingIssue | None:
    """Flag a cached DOMAIN_SEPARATOR with no block.chainid rebuild path (9.15)."""
    if not _DOMAIN_SCOPE_RE.search(text):
        return None
    cached = _IMMUTABLE_DOMAIN_RE.search(text)
    if cached is None:
        cm = _CONSTRUCTOR_RE.search(text)
        if cm is not None:
            brace = text.find("{", cm.end())
            if brace != -1:
                end = _match(text, brace, "{", "}")
                am = _DOMAIN_ASSIGN_RE.search(text[brace:end + 1])
                if am is not None:
                    cached = am
    if cached is None:
        return None
    if _CHAINID_GUARD_RE.search(text):
        return None
    return EncodingIssue(
        "eip712-cached-domain-not-rebuilt", path, _line_of(text, cached.start()),
        "cached DOMAIN_SEPARATOR", (
            "DOMAIN_SEPARATOR is computed once and cached (immutable / in the "
            "constructor) with no `block.chainid`-change rebuild path; after a "
            "chain fork the contract verifies against the wrong domain and a "
            "pre-fork signature replays — rebuild the separator when "
            "`block.chainid` differs from the cached chain id (signature-replay)"))


def find_encoding_issues(sources: list[tuple[str, str]]) -> list[EncodingIssue]:
    """Flag encodePacked hash collisions and code-size EOA gates."""
    issues: list[EncodingIssue] = []
    for path, text in sources:
        # Comments are blanked, but string literals are preserved: the EIP-712
        # detections read type strings (a `TYPEHASH` literal, `EIP712Domain`),
        # so stripping strings here would blind them.
        text = strip_noncode(text, strings=False)
        # State-variable and local declarations of dynamic type, which the
        # parameter-only set never held. (#2631)
        declared = frozenset(
            set(_STATE_STR_BYTES_RE.findall(text))
            | set(_STATE_ARRAY_RE.findall(text)))
        for f in _functions(text):
            dynamic = f.dynamic | declared
            for km in _KECCAK_PACKED_RE.finditer(f.body):
                packed = f.body.find("(", km.end() - 1)
                close = _match(f.body, packed, "(", ")")
                args = _split_top_level(f.body[packed + 1:close])
                if sum(1 for a in args if _dynamic_arg(a, dynamic)) >= 2:
                    issues.append(EncodingIssue(
                        "encodepacked-collision", path,
                        _line_of(text, f.brace + km.start()),
                        "keccak256(abi.encodePacked(...))",
                        "hashing two or more dynamic values with abi.encodePacked; "
                        "the packed encoding is ambiguous so different inputs can "
                        "collide, use abi.encode for hashing"))

        # The codesize loop is the one detection here that does not need string
        # literals, and keeping them let a revert message ("use isContract(a)
        # instead") fabricate a finding — so it runs over its own fully-stripped
        # text while the EIP-712 detections keep the string-preserving one.
        # (#2797)
        codesize_text = strip_noncode(text)
        for i, line in enumerate(codesize_text.splitlines(), 1):
            m = _CODESIZE_RE.search(line)
            if m and _codesize_blocks(codesize_text, line, m.start()):
                issues.append(EncodingIssue(
                    "extcodesize-eoa-check", path, i, m.group(0).strip(),
                    "code size / isContract used to block contracts; a caller "
                    "bypasses it from within its constructor, where code size is "
                    "still zero, do not rely on code size for access control"))

        issues.extend(_eip712_issues(path, text))
        domain = _cached_domain_issue(path, text)
        if domain is not None:
            issues.append(domain)
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "encoding-safety"
_META = {
    "encodepacked-collision": ("medium", "medium"),
    "extcodesize-eoa-check": ("medium", "medium"),
    "eip712-typehash-struct-mismatch": ("high", "medium"),
    "eip712-dynamic-member-unhashed": ("high", "medium"),
    "eip712-cached-domain-not-rebuilt": ("medium", "medium"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_encoding_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="encoding-scan", command="audit-core encoding-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
