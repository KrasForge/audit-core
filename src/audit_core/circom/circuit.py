"""Circom circuit parsing — the pack's interface-artefact module.

A chain pack parses an IDL, an ABI or a schema. A Circom circuit ships no such
artefact: its interface is the `signal input` / `signal output` declarations
inside each template, plus the `component main {public [...]}` line that names
the entry template and which of its inputs the verifier sees. This module
recovers that structure.

A light brace matcher over blanked source, in the style of the p1 skeletonizer
rather than a compiler: circom's own parser lives behind `circom`, which is
optional here, and the pack must still describe a circuit when the toolchain is
absent. Every scan runs over :func:`audit_core.kernel.strip_noncode` output so a
declaration that appears only in a comment or a string is never read as real.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from audit_core.kernel import strip_noncode

_PRAGMA_RE = re.compile(r"\bpragma\s+circom\s+([0-9][\w.]*)")
_INCLUDE_RE = re.compile(r'\binclude\s+"([^"]+)"')
#: `template T(n)`, plus the `parallel` / `custom` modifiers circom accepts
#: between the keyword and the name. Without them in the pattern the modifier
#: was captured as the name, the `(` then failed, and the template was skipped.
_TEMPLATE_RE = re.compile(
    r"\btemplate\s+(?:(?:parallel|custom)\s+)*(\w+)\s*\(([^)]*)\)")
_FUNCTION_RE = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)")
#: `signal input a;`, `signal output c[4];`, `signal x;` (intermediate).
_SIGNAL_RE = re.compile(
    r"\bsignal\s+(input|output)?\s*(?:\{[^}]*\}\s*)?([A-Za-z_]\w*)((?:\s*\[[^\]]*\])*)")
#: Further names in a comma list after the first (`signal input a, b[2];`).
#: Matched from the end of a `_SIGNAL_RE` hit; stops at `;` or an assignment.
_SIGNAL_MORE_RE = re.compile(r"\s*,\s*([A-Za-z_]\w*)((?:\s*\[[^\]]*\])*)")
#: `component main {public [a, b]} = Tmpl(...);` — the `{public [...]}` block is
#: optional, and its absence is itself meaningful (every input stays private).
_MAIN_RE = re.compile(
    r"\bcomponent\s+main\s*(?:\{\s*public\s*\[([^\]]*)\]\s*\})?\s*=\s*(\w+)\s*\(")


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _match_brace(code: str, open_idx: int) -> int:
    """Index just past the ``}`` matching the ``{`` at *open_idx*."""
    depth = 0
    for i in range(open_idx, len(code)):
        if code[i] == "{":
            depth += 1
        elif code[i] == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return len(code)


@dataclass(frozen=True)
class Signal:
    """One declared signal."""

    name: str
    kind: str      # "input" | "output" | "intermediate"
    line: int
    dims: str = ""  # "" for a scalar, else the raw "[n][m]" text

    def to_dict(self) -> dict:
        return {"name": self.name, "kind": self.kind, "line": self.line,
                "dims": self.dims}


@dataclass
class Template:
    """One `template Name(params) { … }` with its signal interface."""

    name: str
    params: list[str]
    line: int
    file: str
    body: str = ""
    start: int = 0          # offset of the body's first byte in the blanked file
    signals: list[Signal] = field(default_factory=list)

    @property
    def inputs(self) -> list[Signal]:
        return [s for s in self.signals if s.kind == "input"]

    @property
    def outputs(self) -> list[Signal]:
        return [s for s in self.signals if s.kind == "output"]

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "params": self.params,
            "file": self.file,
            "line": self.line,
            "signals": [s.to_dict() for s in self.signals],
            "inputs": len(self.inputs),
            "outputs": len(self.outputs),
        }


@dataclass
class MainComponent:
    """The `component main` line: the entry template and its public inputs."""

    template: str
    public_signals: list[str]
    file: str
    line: int

    def to_dict(self) -> dict:
        return {"template": self.template, "publicSignals": self.public_signals,
                "file": self.file, "line": self.line}


@dataclass
class Circuit:
    """Everything the pack recovers from one circuit tree."""

    templates: list[Template] = field(default_factory=list)
    functions: list[str] = field(default_factory=list)
    includes: list[str] = field(default_factory=list)
    pragmas: list[str] = field(default_factory=list)
    main: MainComponent | None = None
    #: Every `component main` seen across the tree. circom rejects more than one
    #: per compilation, so two here means the tree holds two separate circuits
    #: and `main` is an arbitrary pick between them. A caller that would compare
    #: one circuit against another circuit's artefact has to be able to tell.
    mains: list[MainComponent] = field(default_factory=list)

    def template_named(self, name: str) -> Template | None:
        for t in self.templates:
            if t.name == name:
                return t
        return None


def _params(raw: str) -> list[str]:
    return [p.strip() for p in raw.split(",") if p.strip()]


def parse_file(path: str, src: str) -> tuple[list[Template], list[str], list[str], list[str], MainComponent | None]:
    """Parse one circuit file into ``(templates, functions, includes, pragmas, main)``."""
    code = strip_noncode(src)
    # `include "path"` carries its path INSIDE a string literal, which the
    # default blanking replaces with spaces — so scanning `code` for includes
    # found every include statement and an empty path every time. Comments still
    # go, so a commented-out include is still not counted.
    code_strings = strip_noncode(src, strings=False)
    templates: list[Template] = []
    for m in _TEMPLATE_RE.finditer(code):
        brace = code.find("{", m.end())
        if brace == -1:
            continue
        end = _match_brace(code, brace)
        body = code[brace + 1:end]
        tmpl = Template(
            name=m.group(1), params=_params(m.group(2)),
            line=_line_of(code, m.start()), file=path,
            body=body, start=brace + 1)
        for sm in _SIGNAL_RE.finditer(body):
            kind = sm.group(1) or "intermediate"
            line = _line_of(code, brace + 1 + sm.start())
            tmpl.signals.append(Signal(
                name=sm.group(2), kind=kind, line=line,
                dims=(sm.group(3) or "").strip()))
            # `signal input a, b;` declares both; recording only `a` left `b`
            # invisible to every check, all of which filter on declared names.
            pos = sm.end()
            while (more := _SIGNAL_MORE_RE.match(body, pos)) is not None:
                tmpl.signals.append(Signal(
                    name=more.group(1), kind=kind, line=line,
                    dims=(more.group(2) or "").strip()))
                pos = more.end()
        templates.append(tmpl)

    functions = [m.group(1) for m in _FUNCTION_RE.finditer(code)]
    includes = [m.group(1) for m in _INCLUDE_RE.finditer(code_strings)]
    pragmas = [m.group(1) for m in _PRAGMA_RE.finditer(code)]

    main: MainComponent | None = None
    mm = _MAIN_RE.search(code)
    if mm is not None:
        public = [s.strip() for s in (mm.group(1) or "").split(",") if s.strip()]
        main = MainComponent(
            template=mm.group(2), public_signals=public,
            file=path, line=_line_of(code, mm.start()))
    return templates, functions, includes, pragmas, main


def parse_sources(sources: list[tuple[str, str]]) -> Circuit:
    """Parse ``(relpath, text)`` pairs into one :class:`Circuit`.

    A tree may declare `component main` in only one file (circom rejects more
    than one), so the first one found wins and the rest are ignored rather than
    treated as rival entry points.
    """
    circuit = Circuit()
    for path, src in sources:
        templates, functions, includes, pragmas, main = parse_file(path, src)
        circuit.templates.extend(templates)
        circuit.functions.extend(functions)
        for inc in includes:
            if inc not in circuit.includes:
                circuit.includes.append(inc)
        for pragma in pragmas:
            if pragma not in circuit.pragmas:
                circuit.pragmas.append(pragma)
        if main is not None:
            circuit.mains.append(main)
            if circuit.main is None:
                circuit.main = main
    return circuit
