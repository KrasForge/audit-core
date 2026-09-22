"""Solidity/Yul frontend — a typed AST + normalized IR (#2054).

The detectors reconstruct the same structural facts (which contracts exist, their
functions, visibility/mutability, state variables, assembly blocks) over and over
with ad-hoc regex per pass. This module is a **single** structural frontend: it
parses a source unit once into a typed AST of frozen value objects, so a detector
reads `contract.functions` instead of re-deriving function spans.

It routes comment/string stripping through the kernel seam
(:mod:`audit_core.kernel`), so when the native `audit-core-kernel` (#2053) is
built the lexing accelerates transparently; otherwise it uses the pure-Python
`_solparse` path. The parse is *structural* (brace-matched, offset-preserving),
not a full compiler — the precise typed AST over `solc`'s own AST is the kernel's
job (#2052); this is the pure-Python frontend that ships under graceful
degradation today, with a stable node vocabulary the later native parser fills.

`SourceUnit.to_dict()` is the **normalized IR**: a JSON-serialisable form the
Datalog fact extractor (#2055) and the skeleton (#2058) consume.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.kernel import strip_noncode

# ── Typed AST nodes (frozen value objects) ──────────────────────────────────


@dataclass(frozen=True, slots=True)
class Parameter:
    """A function parameter or return value: ``uint256 amount`` -> (type, name)."""

    type: str
    name: str = ""

    def to_dict(self) -> dict:
        return {"type": self.type, "name": self.name}


@dataclass(frozen=True, slots=True)
class FunctionNode:
    """A function, modifier, or constructor with its control-surface metadata."""

    name: str
    kind: str  # function | modifier | constructor | fallback | receive
    visibility: str  # public | private | internal | external | ""
    mutability: str  # view | pure | payable | ""
    modifiers: tuple[str, ...]
    params: tuple[Parameter, ...]
    returns: tuple[Parameter, ...]
    line: int
    has_assembly: bool = False
    # The function body text (between the braces), comments/strings already
    # stripped. Kept for fact extraction (#2055); excluded from the normalized
    # IR (to_dict) to keep it lean.
    body: str = ""

    @property
    def reachable(self) -> bool:
        """Externally callable (public/external), so its params are attacker input."""
        return self.visibility in ("public", "external")

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "visibility": self.visibility,
            "mutability": self.mutability,
            "modifiers": list(self.modifiers),
            "params": [p.to_dict() for p in self.params],
            "returns": [p.to_dict() for p in self.returns],
            "line": self.line,
            "hasAssembly": self.has_assembly,
        }


@dataclass(frozen=True, slots=True)
class StateVarNode:
    """A contract-level state variable."""

    type: str
    name: str
    visibility: str  # public | private | internal | ""
    constant: bool
    line: int

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "name": self.name,
            "visibility": self.visibility,
            "constant": self.constant,
            "line": self.line,
        }


@dataclass(frozen=True, slots=True)
class ContractNode:
    """A contract / interface / library / abstract contract."""

    name: str
    kind: str  # contract | interface | library | abstract
    bases: tuple[str, ...]
    functions: tuple[FunctionNode, ...]
    state_vars: tuple[StateVarNode, ...]
    line: int

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "kind": self.kind,
            "bases": list(self.bases),
            "functions": [f.to_dict() for f in self.functions],
            "stateVars": [v.to_dict() for v in self.state_vars],
            "line": self.line,
        }


@dataclass(frozen=True, slots=True)
class SourceUnit:
    """A parsed source file: pragmas, imports, and top-level contracts."""

    path: str
    pragmas: tuple[str, ...]
    imports: tuple[str, ...]
    contracts: tuple[ContractNode, ...]

    def to_dict(self) -> dict:
        """The normalized IR — a JSON-serialisable form for downstream consumers."""
        return {
            "path": self.path,
            "pragmas": list(self.pragmas),
            "imports": list(self.imports),
            "contracts": [c.to_dict() for c in self.contracts],
        }


# ── Structural parser ───────────────────────────────────────────────────────

_PRAGMA_RE = re.compile(r"^\s*pragma\s+([^\n;]+);", re.MULTILINE)
#: Any Solidity import, in any of its forms and ACROSS HOWEVER MANY LINES it is
#: written: `import "x";`, `import {A} from "x";`, `import * as L from "x";`, and
#: the brace list broken over several lines that OpenZeppelin v5 / LayerZero
#: house style uses. The body used to be `[^\n;]*?`, which cannot cross a
#: newline, so a multi-line brace import was invisible to every consumer of this
#: pattern -- the IR's `imports` tuple silently dropped it, and the p5 scribble
#: workspace (which carried a byte-identical copy of this regex) staged an
#: import closure with holes in it, so `scribble --arm` died on "Couldn't find
#: <dep>" and armed NONE of the derived annotations. Excluding the quote
#: characters instead of the newline keeps the match bounded to one statement.
#: (#3800)
IMPORT_SPEC_RE = re.compile(r"""^\s*import\s+[^;"']*["']([^"']+)["']""",
                            re.MULTILINE)
#: Back-compat alias for this module's own use.
_IMPORT_RE = IMPORT_SPEC_RE
_CONTRACT_RE = re.compile(
    r"\b(?P<abstract>abstract\s+)?(?P<kind>contract|interface|library)\s+"
    r"(?P<name>\w+)(?P<bases>[^{]*)\{",
)
_FUNC_RE = re.compile(
    r"\b(?P<kind>function|modifier|constructor)\b\s*(?P<name>\w+)?\s*\(",
)
_STATEVAR_RE = re.compile(
    r"^\s*(?P<type>mapping\s*\(.*?\)|[A-Za-z_][\w.\[\]]*(?:\s*\[[^\]]*\])?)\s+"
    r"(?P<mods>(?:(?:public|private|internal|constant|immutable|override)\s+)*)"
    r"(?P<name>\w+)\s*(?:=[^;]*)?;",
)
_MAPPING_TYPE_RE = re.compile(r"^mapping\s*\(")
_VIS_RE = re.compile(r"\b(public|private|internal|external)\b")
_MUT_RE = re.compile(r"\b(view|pure|payable)\b")
_MODIFIER_TOKEN_RE = re.compile(r"\b([a-z]\w*)\s*(?:\([^)]*\))?", re.IGNORECASE)
_BASE_RE = re.compile(r"\bis\b(?P<bases>[^{]+)")


def _match_brace(text: str, open_pos: int) -> int:
    """Index of the ``}`` matching the ``{`` at *open_pos* (or ``len(text)``)."""
    depth = 0
    i = open_pos
    while i < len(text):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text)


def _match_paren(text: str, open_pos: int) -> int:
    depth = 0
    i = open_pos
    while i < len(text):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return len(text)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _split_params(raw: str) -> tuple[Parameter, ...]:
    """Parse a parameter list body (without the parens) into typed params."""
    raw = raw.strip()
    if not raw:
        return ()
    out: list[Parameter] = []
    depth = 0
    cur = ""
    for ch in raw:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(_one_param(cur))
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(_one_param(cur))
    return tuple(p for p in out if p.type)


def _one_param(tok: str) -> Parameter:
    parts = tok.split()
    # Drop data-location / modifier keywords so the last token is the name.
    keywords = {"memory", "calldata", "storage", "indexed"}
    parts = [p for p in parts if p not in keywords]
    if not parts:
        return Parameter("")
    if len(parts) == 1:
        return Parameter(parts[0])
    return Parameter(" ".join(parts[:-1]), parts[-1])


def _parse_functions(body: str, base_offset: int, full: str) -> tuple[FunctionNode, ...]:
    funcs: list[FunctionNode] = []
    for m in _FUNC_RE.finditer(body):
        kind = m.group("kind")
        name = m.group("name") or ("constructor" if kind == "constructor" else "")
        paren_open = body.find("(", m.end() - 1)
        paren_close = _match_paren(body, paren_open)
        params = _split_params(body[paren_open + 1 : paren_close])
        # Signature tail: everything between ) and the body { (or ;).
        brace = body.find("{", paren_close)
        semi = body.find(";", paren_close)
        tail_end = brace if brace != -1 and (semi == -1 or brace < semi) else semi
        if tail_end == -1:
            continue
        tail = body[paren_close + 1 : tail_end]
        returns: tuple[Parameter, ...] = ()
        rm = re.search(r"\breturns\s*\(", tail)
        if rm:
            r_open = paren_close + 1 + rm.end() - 1
            r_close = _match_paren(body, r_open)
            returns = _split_params(body[r_open + 1 : r_close])
            tail = tail[: rm.start()]
        vis_m = _VIS_RE.search(tail)
        mut_m = _MUT_RE.search(tail)
        # Modifiers: identifier tokens in the tail that are not vis/mut/keywords.
        reserved = {"public", "private", "internal", "external", "view", "pure",
                    "payable", "returns", "virtual", "override"}
        modifiers = tuple(
            t for t in _MODIFIER_TOKEN_RE.findall(tail)
            if t not in reserved and not t.isupper()
        )
        fn_kind = kind
        if kind == "function" and not name:
            fn_kind = "fallback"
        has_assembly = False
        fn_body = ""
        if brace != -1 and (semi == -1 or brace < semi):
            body_end = _match_brace(body, brace)
            fn_body = body[brace + 1 : body_end]
            has_assembly = "assembly" in fn_body
        funcs.append(FunctionNode(
            name=name or "",
            kind=fn_kind,
            visibility=vis_m.group(1) if vis_m else "",
            mutability=mut_m.group(1) if mut_m else "",
            modifiers=modifiers,
            params=params,
            returns=returns,
            line=_line_of(full, base_offset + m.start()),
            has_assembly=has_assembly,
            body=fn_body,
        ))
    return tuple(funcs)


def _is_state_var_type(vtype: str) -> bool:
    """Whether a matched ``type`` group is a real state-variable type.

    The plain alternative of `_STATEVAR_RE` can never contain a paren, so a
    paren here only ever comes from the ``mapping(...)`` alternative. The old
    guard stripped the bare word ``mapping`` and then rejected any type that
    still held a "(" — which rejected *every* mapping, and together with the
    ``mapping(`` entry in the skip tuple made mapping state variables
    unparseable: `conservation_scan` and `effect_scan` saw no mapping-based
    accounting at all. Accept a balanced ``mapping(...)`` (nesting included)
    and keep rejecting anything else paren-shaped, which is not a
    declaration. (#2578)
    """
    if "(" not in vtype and ")" not in vtype:
        return True
    if not _MAPPING_TYPE_RE.match(vtype):
        return False
    return vtype.endswith(")") and vtype.count("(") == vtype.count(")")


def _parse_state_vars(body: str, base_offset: int, full: str) -> tuple[StateVarNode, ...]:
    out: list[StateVarNode] = []
    depth = 0
    pos = 0
    for line in body.splitlines(keepends=True):
        stripped = line.strip()
        # Only depth-0 (contract-level) lines, and not inside a function body.
        # `mapping(` used to be skipped here, so a mapping declaration never even
        # reached the regex — mapping state vars are storage like any other. (#2578)
        if depth == 0 and stripped and not stripped.startswith((
            "function", "modifier", "constructor", "event", "error", "struct",
            "enum", "using", "import", "pragma", "//",
        )):
            m = _STATEVAR_RE.match(stripped)
            if m and _is_state_var_type(m.group("type")):
                mods = m.group("mods")
                vis_m = _VIS_RE.search(mods)
                out.append(StateVarNode(
                    type=m.group("type").strip(),
                    name=m.group("name"),
                    visibility=vis_m.group(1) if vis_m else "",
                    constant="constant" in mods or "immutable" in mods,
                    line=_line_of(full, base_offset + pos),
                ))
        depth += line.count("{") - line.count("}")
        depth = max(depth, 0)
        pos += len(line)
    return tuple(out)


def parse(source: str, path: str = "") -> SourceUnit:
    """Parse *source* into a :class:`SourceUnit` typed AST.

    Comments and string literals are stripped through the kernel seam first (so
    a ``//`` or ``/*`` inside a string never confuses the structural parse), with
    offsets preserved so line numbers stay accurate.
    """
    code = strip_noncode(source)
    # Pragmas and import paths live in code we must read verbatim — an import
    # path is a string literal, which the default strip blanks. Use a
    # comments-stripped-but-strings-kept pass for those two.
    code_with_strings = strip_noncode(source, strings=False)
    pragmas = tuple(m.group(1).strip() for m in _PRAGMA_RE.finditer(code_with_strings))
    imports = tuple(m.group(1) for m in _IMPORT_RE.finditer(code_with_strings))
    contracts: list[ContractNode] = []
    for m in _CONTRACT_RE.finditer(code):
        brace = code.find("{", m.end() - 1)
        end = _match_brace(code, brace)
        body = code[brace + 1 : end]
        base_off = brace + 1
        bases: tuple[str, ...] = ()
        bm = _BASE_RE.search(m.group("bases"))
        if bm:
            bases = tuple(
                b.split("(")[0].strip()
                for b in bm.group("bases").split(",")
                if b.strip()
            )
        kind = "abstract" if m.group("abstract") else m.group("kind")
        contracts.append(ContractNode(
            name=m.group("name"),
            kind=kind,
            bases=bases,
            functions=_parse_functions(body, base_off, code),
            state_vars=_parse_state_vars(body, base_off, code),
            line=_line_of(code, m.start()),
        ))
    return SourceUnit(path=path, pragmas=pragmas, imports=imports, contracts=tuple(contracts))


def parse_sources(sources: list[tuple[str, str]]) -> list[SourceUnit]:
    """Parse the p3 ``[(path, text)]`` source model into typed ASTs."""
    return [parse(text, path) for path, text in sources]


# ── Skeleton over the real AST (#2058) ──────────────────────────────────────


def _fn_signature(fn: FunctionNode) -> str:
    """Reconstruct a function/modifier signature from the typed AST."""
    params = ", ".join(
        (f"{p.type} {p.name}".strip()) for p in fn.params
    )
    head = f"{fn.kind} {fn.name}".strip() if fn.name else fn.kind
    parts = [f"{head}({params})"]
    if fn.visibility:
        parts.append(fn.visibility)
    if fn.mutability:
        parts.append(fn.mutability)
    parts.extend(fn.modifiers)
    if fn.returns:
        rets = ", ".join((f"{p.type} {p.name}".strip()) for p in fn.returns)
        parts.append(f"returns ({rets})")
    return " ".join(parts)


def _elided_body(fn: FunctionNode) -> str:
    """``{ /* N lines */ }`` for a body-bearing member, or ``;`` for a declaration."""
    if not fn.body.strip():
        return ";"
    n = fn.body.count("\n") + 1
    return f"{{ /* {n} lines */ }}"


def render_skeleton(unit: SourceUnit) -> str:
    """Render a :class:`SourceUnit` as a signature-level skeleton (#2058).

    Built from the typed AST rather than text brace-matching: every contract,
    its state variables, and every function/modifier **signature** with the body
    elided to ``{ /* N lines */ }`` — the whole control surface at a fraction of
    the source tokens. Normalized (formatting-independent), which the text
    skeletonizer cannot be.
    """
    out: list[str] = []
    for c in unit.contracts:
        header = f"{c.kind} {c.name}"
        if c.bases:
            header += " is " + ", ".join(c.bases)
        out.append(f"{header} {{  // L{c.line}")
        for v in c.state_vars:
            vis = f" {v.visibility}" if v.visibility else ""
            const = " constant" if v.constant else ""
            out.append(f"    {v.type}{vis}{const} {v.name};")
        for fn in c.functions:
            body = _elided_body(fn)
            joiner = " " if body != ";" else ""
            out.append(f"    {_fn_signature(fn)}{joiner}{body}  // L{fn.line}")
        out.append("}")
    return "\n".join(out)


def skeleton_from_source(source: str, path: str = "") -> str:
    """Parse *source* and render its AST skeleton in one step."""
    return render_skeleton(parse(source, path))
