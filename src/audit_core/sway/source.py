"""Heuristic Sway source scanner for Fuel contracts, predicates, and scripts.

Full Sway parsing is out of scope; like the practical static analyzers in this
space, we recover the structures that matter for auditing a Sway program with
targeted regex passes and balanced-delimiter matching: the program's kind
(``contract;`` / ``predicate;`` / ``script;`` / ``library;``), ``abi Name { ... }``
interface declarations, ``impl Trait for Contract { fn ... }`` blocks and the
methods they implement (including their ``#[storage(read)]``/``#[storage(write)]``/
``#[payable]`` attributes), the ``storage { ... }`` and ``configurable { ... }``
blocks, and a predicate/script's top-level ``fn main() { ... }`` entrypoint.

The extracted model is intentionally shallow and lossy where Sway is ambiguous;
detectors treat every field as a hint, not ground truth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.sway.detectors import SourceFile

# The four Sway program kinds, declared by the first statement in a file.
PROGRAM_KINDS = ("contract", "predicate", "script", "library")


@dataclass
class SwayFn:
    """One method recovered from an ``impl Trait for Contract`` block, or a
    predicate/script's top-level ``fn main()``."""

    name: str
    impl_type: str           # the abi/trait name the impl is for, or
                              # "<predicate>"/"<script>" for a program's main()
    params: str               # raw parameter list text (between the parens)
    body: str                 # brace-matched body text (without the outer braces)
    is_pub: bool               # exported: an ABI method or a program entrypoint
    storage_read: bool         # carries a #[storage(read)] (or read+write) attribute
    storage_write: bool        # carries a #[storage(write)] (or read+write) attribute
    is_payable: bool           # carries a #[payable] attribute
    file: str
    line: int                  # 1-indexed line of the fn keyword


@dataclass
class SwayImpl:
    """One ``impl Trait for Contract`` block and its methods."""

    impl_type: str    # the abi/trait name (what the impl implements)
    target: str        # the type the impl is for (usually "Contract")
    file: str
    line: int
    fns: list[SwayFn] = field(default_factory=list)


def load_program(program_dir: Path) -> list[SourceFile]:
    """Read every ``.sw`` file under *program_dir*, skipping build output."""
    program_dir = Path(program_dir)
    sources: list[SourceFile] = []
    for path in sorted(program_dir.rglob("*.sw")):
        parts = set(path.parts)
        if "out" in parts or ".git" in parts:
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


def joined_text(sources: list[SourceFile]) -> str:
    """All source text concatenated; handy for program-level presence checks."""
    return "\n".join(sf.text for sf in sources)


_PROGRAM_TYPE_RE = re.compile(
    r"^\s*(?P<kind>contract|predicate|script|library)\s*;", re.MULTILINE
)
_ABI_RE = re.compile(r"\babi\s+(?P<name>\w+)\b")
_IMPL_HEAD_RE = re.compile(r"\bimpl\s+(?P<trait>\w+)\s+for\s+(?P<target>\w+)\b")
_FN_HEAD_RE = re.compile(
    r"(?P<attrs>(?:#\[[^\]]*\]\s*)*)"
    r"fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\("
)
_MAIN_FN_RE = re.compile(
    r"(?P<attrs>(?:#\[[^\]]*\]\s*)*)"
    r"fn\s+main\s*\("
)
_STORAGE_ATTR_RE = re.compile(r"#\[storage\(\s*(?P<modes>[^)]*)\)\]")
_PAYABLE_RE = re.compile(r"#\[payable\]")
_STORAGE_BLOCK_RE = re.compile(r"\bstorage\s*\{")
_CONFIGURABLE_BLOCK_RE = re.compile(r"\bconfigurable\s*\{")
_TOP_FIELD_RE = re.compile(r"^\s*(?P<name>\w+)\s*:", re.MULTILINE)
_CROSS_CALL_RE = re.compile(r"\babi\s*\(\s*\w+\s*,")

# Upgrade / proxy signals: a manually-implemented upgrade or proxy pattern.
# FuelVM contracts are immutable once deployed -- there is no automatic
# upgradeability -- so this only fires on a hand-rolled dispatch/proxy path.
UPGRADE_SIGNAL_RE = re.compile(
    r"\b(set_implementation|upgrade_to|upgradeto|implementation_slot|"
    r"proxy_admin|migrate|target_contract)\b",
    re.IGNORECASE,
)


def is_sway(sources: list[SourceFile]) -> bool:
    """True if the program carries Sway markers."""
    for sf in sources:
        text = sf.text
        if _PROGRAM_TYPE_RE.search(text):
            return True
        if _ABI_RE.search(text):
            return True
        if _STORAGE_BLOCK_RE.search(text) or _CONFIGURABLE_BLOCK_RE.search(text):
            return True
    return False


def program_kind(sources: list[SourceFile]) -> str:
    """The declared program kind (contract/predicate/script/library), or
    "unknown" if no file declares one."""
    for sf in sources:
        m = _PROGRAM_TYPE_RE.search(sf.text)
        if m:
            return m.group("kind")
    return "unknown"


def abi_names(sources: list[SourceFile]) -> list[str]:
    """Names of ``abi Name { ... }`` interfaces across *sources*, in file order."""
    names: list[str] = []
    for sf in sources:
        for m in _ABI_RE.finditer(sf.text):
            names.append(m.group("name"))
    return names


def _block_field_names(text: str, block_re: re.Pattern[str]) -> list[str]:
    """Field names declared at the top level of every *block_re* match in *text*."""
    names: list[str] = []
    for m in block_re.finditer(text):
        body, _ = _match_delim(text, m.end() - 1, "{", "}")
        for fm in _TOP_FIELD_RE.finditer(body):
            names.append(fm.group("name"))
    return names


def storage_field_names(sources: list[SourceFile]) -> list[str]:
    """Field names declared in every ``storage { ... }`` block."""
    names: list[str] = []
    for sf in sources:
        names.extend(_block_field_names(sf.text, _STORAGE_BLOCK_RE))
    return names


def configurable_names(sources: list[SourceFile]) -> list[str]:
    """Field names declared in every ``configurable { ... }`` block."""
    names: list[str] = []
    for sf in sources:
        names.extend(_block_field_names(sf.text, _CONFIGURABLE_BLOCK_RE))
    return names


def _parse_attrs(attrs: str) -> tuple[bool, bool, bool]:
    """Return (storage_read, storage_write, is_payable) parsed from an attribute run."""
    storage_read = False
    storage_write = False
    m = _STORAGE_ATTR_RE.search(attrs)
    if m:
        modes = m.group("modes")
        storage_read = "read" in modes
        storage_write = "write" in modes
    is_payable = bool(_PAYABLE_RE.search(attrs))
    return storage_read, storage_write, is_payable


def parse_impls(sources: list[SourceFile]) -> list[SwayImpl]:
    """Parse every ``impl Trait for Contract`` block and the methods it implements."""
    impls: list[SwayImpl] = []
    for sf in sources:
        text = sf.text
        for hm in _IMPL_HEAD_RE.finditer(text):
            brace = text.find("{", hm.end())
            if brace == -1:
                continue
            body, _ = _match_delim(text, brace, "{", "}")
            impl = SwayImpl(
                impl_type=hm.group("trait"),
                target=hm.group("target"),
                file=sf.path,
                line=_line_of(text, hm.start()),
            )
            body_base = brace + 1
            for fm in _FN_HEAD_RE.finditer(body):
                paren_open = fm.end() - 1
                params, after_params = _match_delim(body, paren_open, "(", ")")
                fn_brace = body.find("{", after_params)
                semi = body.find(";", after_params)
                if fn_brace == -1 or (semi != -1 and semi < fn_brace):
                    continue  # declaration without a body
                fn_body, _ = _match_delim(body, fn_brace, "{", "}")
                storage_read, storage_write, is_payable = _parse_attrs(
                    fm.group("attrs") or ""
                )
                impl.fns.append(SwayFn(
                    name=fm.group("name"),
                    impl_type=impl.impl_type,
                    params=params.strip(),
                    body=fn_body,
                    is_pub=True,
                    storage_read=storage_read,
                    storage_write=storage_write,
                    is_payable=is_payable,
                    file=sf.path,
                    line=_line_of(text, body_base + fm.start()),
                ))
            impls.append(impl)
    return impls


def main_functions(sources: list[SourceFile]) -> list[SwayFn]:
    """Top-level ``fn main()`` entrypoints for predicate/script programs.

    Contracts and libraries have no ``main()``; only files whose declared
    program kind is ``predicate`` or ``script`` are scanned.
    """
    out: list[SwayFn] = []
    for sf in sources:
        pm = _PROGRAM_TYPE_RE.search(sf.text)
        kind = pm.group("kind") if pm else None
        if kind not in ("predicate", "script"):
            continue
        text = sf.text
        m = _MAIN_FN_RE.search(text)
        if not m:
            continue
        paren_open = m.end() - 1
        params, after_params = _match_delim(text, paren_open, "(", ")")
        fn_brace = text.find("{", after_params)
        if fn_brace == -1:
            continue
        fn_body, _ = _match_delim(text, fn_brace, "{", "}")
        storage_read, storage_write, is_payable = _parse_attrs(m.group("attrs") or "")
        out.append(SwayFn(
            name="main",
            impl_type=f"<{kind}>",
            params=params.strip(),
            body=fn_body,
            is_pub=True,
            storage_read=storage_read,
            storage_write=storage_write,
            is_payable=is_payable,
            file=sf.path,
            line=_line_of(text, m.start()),
        ))
    return out


def exported_functions(sources: list[SourceFile]) -> list[SwayFn]:
    """Every ABI method plus any predicate/script ``main()`` across *sources*."""
    out: list[SwayFn] = []
    for impl in parse_impls(sources):
        out.extend(impl.fns)
    out.extend(main_functions(sources))
    return out


def cross_contract_calls(sources: list[SourceFile]) -> int:
    """Count of ``abi(Trait, id)`` cross-contract call-cast sites."""
    return sum(len(_CROSS_CALL_RE.findall(sf.text)) for sf in sources)
