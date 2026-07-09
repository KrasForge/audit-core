"""Heuristic FunC + Tact source scanner for TON contracts.

Full FunC/Tact parsing is out of scope; like the practical static analyzers in
this space, we recover the structures that matter for auditing a TON program
with targeted regex passes and balanced-brace matching.

**FunC** has no ``impl``/module wrapper: every function is a top-level
declaration of the shape ``<return-type> name(<params>) <specifiers> { <body>
}``. We recover the well-known entrypoints (``recv_internal``/
``recv_external``), get-methods (marked with the ``method_id`` specifier or,
in newer FunC, a leading ``get`` keyword), and plain global functions, along
with their ``impure``/``inline`` specifiers -- without attempting to parse the
return-type expression itself (FunC's tuple return types make that
ambiguous with a regex, and no detector needs it).

**Tact** wraps its members in ``contract Name { ... }`` blocks: ``init(...)``,
``receive(...)``/``receive("comment")``, ``bounced(...)``, ``get fun
name(...)``, and plain ``fun name(...)``.

The extracted model is intentionally shallow and lossy where FunC/Tact is
ambiguous; detectors treat every field as a hint, not ground truth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.ton.detectors import SourceFile

# File extensions the loader reads. FunC ships both `.fc` (modern) and `.func`
# (legacy) extensions; Tact uses `.tact`.
FUNC_EXTS = (".fc", ".func")
TACT_EXT = ".tact"

# A FunC function is a "get-method" (callable off-chain, read-only -- any
# on-chain storage write it performs does not persist) if it carries the
# `method_id` specifier or a leading `get` keyword. A Tact `get fun` is the
# same concept. `recv_internal`/`recv_external`/`init`/`receive`/`bounced` are
# the on-chain, message-triggered entrypoints.
ENTRY_KINDS = frozenset({"recv_internal", "recv_external", "init", "receive", "bounced"})
GET_KINDS = frozenset({"get_method", "get_fun"})

# Code-replacement / upgrade signals. FunC replaces the running code via
# `set_code(new_code)` (only takes effect on the *next* transaction, since TVM
# executes with the code cell loaded at the start of the current one); Tact
# has no first-class upgrade primitive but projects sometimes hand-roll the
# same `setCode`-shaped low-level call.
UPGRADE_SIGNAL_RE = re.compile(r"\bset_code\s*\(|\bsetCode\b|\bupgrade\w*\b", re.IGNORECASE)

_FUNC_MARKER_RE = re.compile(
    r"\brecv_internal\b|\brecv_external\b|\bimpure\b|#pragma\s+version"
)
_TACT_MARKER_RE = re.compile(
    r"\bcontract\s+\w+(?:\s+with\b)?\s*\{|\bmessage\s*\(?\s*(?:0x[0-9a-fA-F]+\s*\)?\s*)?\w+\s*\{|"
    r"\btrait\s+\w+"
)

_SKIP_DIR_NAMES = frozenset({"out", ".git", "node_modules", "build", "dist", ".ton"})


@dataclass
class TonFn:
    """One function recovered from a FunC top-level declaration, or a Tact
    contract's ``init``/``receive``/``bounced``/``get fun``/``fun`` member."""

    name: str
    # FunC: "recv_internal" | "recv_external" | "get_method" | "function"
    # Tact:  "init" | "receive" | "bounced" | "get_fun" | "function"
    kind: str
    language: str              # "func" | "tact"
    contract: str               # enclosing Tact contract name, "" for FunC
    params: str                  # raw parameter list text (between the parens)
    body: str                    # brace-matched body text (without outer braces)
    impure: bool = False           # FunC: carries the `impure` specifier
    method_id: str = ""             # FunC get-method: the method_id(N) argument, if any
    selector: str = ""              # Tact receive(): the message type / string literal, if any
    file: str = ""
    line: int = 0                   # 1-indexed line of the fn signature


@dataclass
class TactContract:
    """One Tact ``contract Name { ... }`` block: its declared fields and
    ``init``/``receive``/``bounced``/``fun``/``get fun`` members."""

    name: str
    file: str
    line: int
    fields: list[str] = field(default_factory=list)
    fns: list[TonFn] = field(default_factory=list)


def load_program(program_dir: Path) -> list[SourceFile]:
    """Read every ``.fc``/``.func``/``.tact`` file under *program_dir*,
    skipping build output and dependency directories."""
    program_dir = Path(program_dir)
    sources: list[SourceFile] = []
    exts = (*FUNC_EXTS, TACT_EXT)
    for path in sorted(program_dir.rglob("*")):
        if not path.is_file() or path.suffix not in exts:
            continue
        if _SKIP_DIR_NAMES & set(path.parts):
            continue
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        sources.append(SourceFile(str(path.relative_to(program_dir)), text))
    return sources


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _match_delim(text: str, open_pos: int, opener: str, closer: str) -> tuple[str, int]:
    """Return (inner_text, index_after_closer) for a balanced delimiter run.

    *open_pos* must index the opening delimiter. If unbalanced, returns the
    remainder and ``len(text)``.
    """
    depth = 0
    for i in range(open_pos, len(text)):
        c = text[i]
        if c == opener:
            depth += 1
        elif c == closer:
            depth -= 1
            if depth == 0:
                return text[open_pos + 1:i], i + 1
    return text[open_pos + 1:], len(text)


def _depth_array(text: str) -> list[int]:
    """Curly-brace nesting depth *before* each index (index ``len(text)`` is
    the depth after the last character). Used to keep top-level matches from
    firing on control-flow-shaped text nested inside another function body."""
    depth = 0
    arr = [0] * (len(text) + 1)
    for i, c in enumerate(text):
        arr[i] = depth
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
    arr[len(text)] = depth
    return arr


def joined_text(sources: list[SourceFile]) -> str:
    """All source text concatenated; handy for program-level presence checks."""
    return "\n".join(sf.text for sf in sources)


def is_func(sources: list[SourceFile]) -> bool:
    """True if the program carries FunC markers."""
    for sf in sources:
        if sf.path.endswith(FUNC_EXTS):
            return True
        if _FUNC_MARKER_RE.search(sf.text):
            return True
    return False


def is_tact(sources: list[SourceFile]) -> bool:
    """True if the program carries Tact markers."""
    for sf in sources:
        if sf.path.endswith(TACT_EXT):
            return True
        if _TACT_MARKER_RE.search(sf.text):
            return True
    return False


def is_ton(sources: list[SourceFile]) -> bool:
    """True if the program carries FunC or Tact markers."""
    return is_func(sources) or is_tact(sources)


# ── FunC: top-level function declarations ───────────────────────────────────

_FUNC_SIG_RE = re.compile(r"(?P<name>[A-Za-z_~][A-Za-z0-9_]*)\s*\((?P<params>[^()]*)\)")
# Everything between the closing ')' and the next '{' (a definition) or ';'
# (a forward declaration / asm function -- skipped). Lazily consumes
# specifiers such as `impure`, `inline`, `inline_ref`, `method_id(100)`.
_FUNC_TAIL_RE = re.compile(r"\s*(?P<specs>[\w\s()]*?)\s*(?P<term>[{;])")
_METHOD_ID_RE = re.compile(r"\bmethod_id\s*(?:\(\s*(?P<mid>[^)]*)\s*\))?")
_IMPURE_RE = re.compile(r"\bimpure\b")


def _prefix_before(text: str, depth_arr: list[int], pos: int) -> str:
    """Text since the previous top-level (depth 0) ``;``/``}`` boundary (or
    start of file) up to *pos* -- the function's return-type run, which may
    carry a leading ``get`` keyword (FunC 0.4+ get-method syntax)."""
    j = pos
    while j > 0 and depth_arr[j - 1] == 0 and text[j - 1] not in ";}":
        j -= 1
    return text[j:pos]


def parse_func_functions(sources: list[SourceFile]) -> list[TonFn]:
    """Parse every top-level FunC function definition: ``recv_internal``,
    ``recv_external``, get-methods (``method_id``/leading ``get``), and plain
    global functions. Forward declarations (terminated by ``;``, e.g. `asm`
    functions) are skipped."""
    out: list[TonFn] = []
    for sf in sources:
        if not sf.path.endswith(FUNC_EXTS):
            continue
        text = sf.text
        depth_arr = _depth_array(text)
        for m in _FUNC_SIG_RE.finditer(text):
            if depth_arr[m.start()] != 0:
                continue  # nested inside another function's body (control flow etc.)
            tail = _FUNC_TAIL_RE.match(text, m.end())
            if not tail or tail.group("term") != "{":
                continue  # forward declaration / asm function / not a definition
            specs_text = tail.group("specs")
            brace_idx = tail.start("term")
            body, _ = _match_delim(text, brace_idx, "{", "}")
            name = m.group("name")
            prefix = _prefix_before(text, depth_arr, m.start())
            mid_m = _METHOD_ID_RE.search(specs_text)
            has_get_kw = bool(re.search(r"\bget\b", prefix))

            if name == "recv_internal":
                kind = "recv_internal"
            elif name == "recv_external":
                kind = "recv_external"
            elif mid_m or has_get_kw:
                kind = "get_method"
            else:
                kind = "function"

            out.append(TonFn(
                name=name,
                kind=kind,
                language="func",
                contract="",
                params=m.group("params").strip(),
                body=body,
                impure=bool(_IMPURE_RE.search(specs_text)),
                method_id=(mid_m.group("mid") or "").strip() if mid_m else "",
                file=sf.path,
                line=_line_of(text, m.start()),
            ))
    return out


# ── Tact: contract { init/receive/bounced/get fun/fun } ─────────────────────

_CONTRACT_RE = re.compile(r"\bcontract\s+(?P<name>\w+)(?:\s+with\s+[\w,\s]+)?\s*\{")
_TACT_MEMBER_RE = re.compile(
    r"\b(?P<kind>get\s+fun|fun|init|receive|bounced)\b\s*"
    r"(?P<name>\w+)?\s*"
    r"\((?P<params>[^()]*)\)"
)
_TACT_TAIL_RE = re.compile(r"\s*(?P<ret>[\w\s:<>.,\[\]]*?)\s*(?P<term>[{;])")
_STRING_SELECTOR_RE = re.compile(r'^"(?P<s>[^"]*)"$')
_FIELD_RE = re.compile(
    r"^[ \t]*(?!fun\b|get\b|init\b|receive\b|bounced\b|const\b|//)"
    r"(?P<name>[A-Za-z_]\w*)\s*:\s*[^;{}=]+(?:=\s*[^;{}]+)?;",
    re.MULTILINE,
)


def parse_tact_contracts(sources: list[SourceFile]) -> list[TactContract]:
    """Parse every ``contract Name { ... }`` block and the fields/members it
    declares."""
    contracts: list[TactContract] = []
    for sf in sources:
        if not sf.path.endswith(TACT_EXT):
            continue
        text = sf.text
        for hm in _CONTRACT_RE.finditer(text):
            brace = hm.end() - 1  # the '{' the head regex ends on
            body, _ = _match_delim(text, brace, "{", "}")
            contract = TactContract(
                name=hm.group("name"),
                file=sf.path,
                line=_line_of(text, hm.start()),
            )
            body_base = brace + 1
            depth_arr = _depth_array(body)
            for fm in _TACT_MEMBER_RE.finditer(body):
                if depth_arr[fm.start()] != 0:
                    continue  # nested inside another member's body
                tail = _TACT_TAIL_RE.match(body, fm.end())
                if not tail or tail.group("term") != "{":
                    continue  # abstract/virtual signature (';') -- no body
                fn_brace = tail.start("term")
                fn_body, _ = _match_delim(body, fn_brace, "{", "}")

                kind_raw = re.sub(r"\s+", " ", fm.group("kind").strip())
                kind = "get_fun" if kind_raw == "get fun" else (
                    "function" if kind_raw == "fun" else kind_raw
                )
                name = fm.group("name") or ""
                if kind in ("init", "receive", "bounced") and not name:
                    name = kind

                selector = ""
                if kind == "receive":
                    raw_params = fm.group("params").strip()
                    sm = _STRING_SELECTOR_RE.match(raw_params)
                    if sm:
                        selector = sm.group("s")
                    elif raw_params:
                        selector = raw_params

                contract.fns.append(TonFn(
                    name=name,
                    kind=kind,
                    language="tact",
                    contract=contract.name,
                    params=fm.group("params").strip(),
                    body=fn_body,
                    selector=selector,
                    file=sf.path,
                    line=_line_of(text, body_base + fm.start()),
                ))
            contract.fields = [
                m.group("name") for m in _FIELD_RE.finditer(body)
                if depth_arr[m.start()] == 0
            ]
            contracts.append(contract)
    return contracts


def contract_names(sources: list[SourceFile]) -> list[str]:
    """Names of ``contract Name { ... }`` blocks across *sources*, in file order."""
    return [c.name for c in parse_tact_contracts(sources)]


def exported_functions(sources: list[SourceFile]) -> list[TonFn]:
    """Every FunC top-level function plus every Tact contract member, across
    *sources*, in file order."""
    out: list[TonFn] = parse_func_functions(sources)
    for contract in parse_tact_contracts(sources):
        out.extend(contract.fns)
    return out


def entry_points(sources: list[SourceFile]) -> list[TonFn]:
    """On-chain, message-triggered entrypoints (excludes get-methods)."""
    return [fn for fn in exported_functions(sources) if fn.kind in ENTRY_KINDS]


def get_methods(sources: list[SourceFile]) -> list[TonFn]:
    """Off-chain, read-only get-methods."""
    return [fn for fn in exported_functions(sources) if fn.kind in GET_KINDS]


# ── message opcodes ──────────────────────────────────────────────────────────

# FunC convention: `const int op::transfer = 0x0f8a7ea5;` -- a hex-valued
# top-level constant. Decimal constants are left alone (indices/flags, not
# message opcodes in practice).
_FUNC_OPCODE_RE = re.compile(
    r"\bconst\s+int\s+(?P<name>[\w:]+)\s*=\s*(?P<value>0x[0-9a-fA-F]+)\s*;"
)
# Tact convention: `message(0x1234) Deposit { ... }` (explicit opcode) or
# `message Deposit { ... }` (compiler-assigned opcode, left blank here).
_TACT_MESSAGE_RE = re.compile(
    r"\bmessage\s*(?:\(\s*(?P<opcode>0x[0-9a-fA-F]+|\d+)\s*\))?\s+(?P<name>\w+)\s*\{"
)


def message_opcodes(sources: list[SourceFile]) -> list[dict]:
    """Message-opcode constants (FunC) / declarations (Tact) across *sources*."""
    out: list[dict] = []
    for sf in sources:
        text = sf.text
        if sf.path.endswith(FUNC_EXTS):
            for m in _FUNC_OPCODE_RE.finditer(text):
                out.append({
                    "name": m.group("name"),
                    "opcode": m.group("value"),
                    "language": "func",
                    "file": sf.path,
                    "line": _line_of(text, m.start()),
                })
        elif sf.path.endswith(TACT_EXT):
            for m in _TACT_MESSAGE_RE.finditer(text):
                out.append({
                    "name": m.group("name"),
                    "opcode": m.group("opcode") or "",
                    "language": "tact",
                    "file": sf.path,
                    "line": _line_of(text, m.start()),
                })
    return out


# ── project markers (Blueprint / toncli) ────────────────────────────────────

def project_markers(program_dir: Path) -> dict[str, bool]:
    """Best-effort presence check for the two common TON dev-tool scaffolds:
    Blueprint (`@ton/blueprint`, TS-based) and toncli (Python-based, older)."""
    program_dir = Path(program_dir)
    blueprint = (program_dir / "blueprint.config.ts").is_file()
    wrappers_dir = program_dir / "wrappers"
    if not blueprint and wrappers_dir.is_dir():
        blueprint = any(wrappers_dir.glob("*.ts"))
    pkg = program_dir / "package.json"
    if not blueprint and pkg.is_file():
        try:
            text = pkg.read_text(errors="replace")
        except OSError:
            text = ""
        blueprint = "@ton/blueprint" in text or "ton-community/blueprint" in text

    toncli = (
        (program_dir / "toncli.yaml").is_file()
        or (program_dir / "toncli.json").is_file()
        or (program_dir / ".toncli").is_dir()
    )
    return {"blueprint": blueprint, "toncli": toncli}
