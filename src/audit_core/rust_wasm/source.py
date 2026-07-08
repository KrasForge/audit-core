"""Heuristic Rust source scanner for generic Rust/Wasm smart contracts.

Full Rust parsing is out of scope. Like the practical static analyzers in this
space, we recover just enough structure to reason about a contract: the set of
``fn`` definitions with their signatures and (brace-matched) bodies, plus which
of them are exported (``pub``). Detectors treat every extracted item as a hint,
not ground truth.

The pack targets no single framework (ink!, near-sdk, Substrate pallets, raw
wasm-bindgen contracts all compile Rust to Wasm), so the model is deliberately
framework-agnostic and text-oriented.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.rust_wasm.detectors import SourceFile


@dataclass
class RustFn:
    """One recovered Rust function."""

    name: str
    params: str          # raw parameter list text (between the parens)
    body: str            # brace-matched body text (without the outer braces)
    is_pub: bool         # exported (pub / pub(...) )
    file: str
    line: int            # 1-indexed line of the fn keyword

    @property
    def lines(self) -> list[str]:
        return self.body.splitlines()


def load_program(program_dir: Path) -> list[SourceFile]:
    """Read every ``.rs`` file under *program_dir*, skipping build output."""
    program_dir = Path(program_dir)
    sources: list[SourceFile] = []
    for path in sorted(program_dir.rglob("*.rs")):
        parts = set(path.parts)
        if "target" in parts or ".git" in parts:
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


_FN_HEAD = re.compile(
    r"(?P<pub>pub\s*(?:\([^)]*\)\s*)?)?"
    r"(?:async\s+|const\s+|unsafe\s+|extern\s+(?:\"[^\"]*\"\s+)?)*"
    r"fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\("
)


def parse_functions(sources: list[SourceFile]) -> list[RustFn]:
    """Recover every ``fn`` with a body across *sources*.

    Signatures without a body (trait method declarations, ``fn foo(...);``) are
    skipped. Parameter lists and bodies are recovered by balanced-delimiter
    matching so nested generics/parens/braces do not truncate them.
    """
    out: list[RustFn] = []
    for sf in sources:
        text = sf.text
        for m in _FN_HEAD.finditer(text):
            paren_open = m.end() - 1
            params, after_params = _match_delim(text, paren_open, "(", ")")
            brace = text.find("{", after_params)
            semi = text.find(";", after_params)
            if brace == -1 or (semi != -1 and semi < brace):
                continue  # declaration without a body
            body, _ = _match_delim(text, brace, "{", "}")
            out.append(RustFn(
                name=m.group("name"),
                params=params.strip(),
                body=body,
                is_pub=bool(m.group("pub")),
                file=sf.path,
                line=_line_of(text, m.start("name")),
            ))
    return out


def joined_text(sources: list[SourceFile]) -> str:
    """All source text concatenated; handy for contract-level presence checks."""
    return "\n".join(sf.text for sf in sources)


def body_line_no(fn: RustFn, offset_in_body: int) -> int:
    """Absolute 1-indexed source line for an *offset_in_body* within fn.body."""
    return fn.line + fn.body.count("\n", 0, offset_in_body)
