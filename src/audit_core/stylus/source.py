"""Heuristic Rust source scanner for Arbitrum Stylus contracts.

Full Rust parsing is out of scope; like the practical static analyzers in this
space, we recover the structures that matter for auditing a Stylus contract with
targeted regex passes and balanced-delimiter matching: the ``#[entrypoint]``
contract struct, ``#[storage]`` / ``sol_storage! {}`` storage structs,
``#[public]`` / ``#[external]`` impl blocks and the methods they expose
(including whether a method is ``#[payable]``), and raw interop call sites
(``call`` / ``delegate_call`` / ``static_call`` / ``RawCall``) used to reach
other (often Solidity) contracts.

The extracted model is intentionally shallow and lossy where Rust is ambiguous;
detectors treat every field as a hint, not ground truth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.stylus.detectors import SourceFile


@dataclass
class StylusFn:
    """One method recovered from a ``#[public]``/``#[external]`` impl block."""

    name: str
    impl_type: str          # the type the impl block is for
    params: str              # raw parameter list text (between the parens)
    body: str                # brace-matched body text (without the outer braces)
    is_pub: bool              # exported (pub fn)
    is_payable: bool          # carries a #[payable] attribute
    file: str
    line: int                # 1-indexed line of the fn keyword


@dataclass
class StylusImpl:
    """One ``#[public]``/``#[external] impl <Type>`` block and its methods."""

    impl_type: str
    file: str
    line: int
    fns: list[StylusFn] = field(default_factory=list)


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


def joined_text(sources: list[SourceFile]) -> str:
    """All source text concatenated; handy for contract-level presence checks."""
    return "\n".join(sf.text for sf in sources)


def is_stylus(sources: list[SourceFile]) -> bool:
    """True if the contract uses Stylus SDK markers."""
    for sf in sources:
        if "stylus_sdk" in sf.text or "#[entrypoint]" in sf.text:
            return True
        if "#[public]" in sf.text or "#[external]" in sf.text:
            return True
        if "sol_storage!" in sf.text:
            return True
    return False


_ENTRYPOINT_RE = re.compile(
    r"#\[entrypoint\]\s*(?:#\[[^\]]*\]\s*)*pub\s+struct\s+(?P<name>\w+)"
)
_STORAGE_STRUCT_RE = re.compile(
    r"#\[storage\]\s*(?:#\[[^\]]*\]\s*)*pub\s+struct\s+(?P<name>\w+)"
)
_SOL_STORAGE_BLOCK_RE = re.compile(r"sol_storage!\s*\{")
_SOL_STORAGE_STRUCT_RE = re.compile(r"pub\s+struct\s+(?P<name>\w+)")
_IMPL_HEAD_RE = re.compile(
    r"#\[(?:public|external)\]\s*impl\s+(?:<[^>]*>\s*)?(?P<name>\w+)"
)
_FN_HEAD_RE = re.compile(
    r"(?P<attrs>(?:#\[[^\]]*\]\s*)*)"
    r"(?P<pub>pub\s+)?fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\("
)
_PAYABLE_RE = re.compile(r"#\[payable\]")
_CALL_RE = re.compile(r"\bcall\s*\(|\bdelegate_call\s*\(|\bstatic_call\s*\(|\bRawCall\b")

# The stylus-sdk ``reentrant`` Cargo feature (off by default) and a literal
# ``#[reentrant]`` source marker, so the signal is recoverable from a
# Cargo.toml *or* from source text alone (useful for single-file test fixtures).
_REENTRANT_CARGO_RE = re.compile(r'features\s*=\s*\[[^\]]*"reentrant"[^\]]*\]')
_REENTRANT_ATTR_RE = re.compile(r"#\[reentrant\]")

# Upgrade / proxy signals: a manually-implemented upgrade or proxy pattern
# (Stylus has no automatic upgradeability).
UPGRADE_SIGNAL_RE = re.compile(
    r"\b(set_implementation|upgrade_to|upgradeto|implementation_slot|"
    r"proxy_admin|migrate)\b",
    re.IGNORECASE,
)


def entrypoint_names(sources: list[SourceFile]) -> list[str]:
    """Names of ``#[entrypoint]`` structs across *sources*, in file order."""
    names: list[str] = []
    for sf in sources:
        for m in _ENTRYPOINT_RE.finditer(sf.text):
            names.append(m.group("name"))
    return names


def storage_struct_names(sources: list[SourceFile]) -> list[str]:
    """Names of ``#[storage]`` structs and ``sol_storage! {}`` structs."""
    names: list[str] = []
    for sf in sources:
        text = sf.text
        for m in _STORAGE_STRUCT_RE.finditer(text):
            names.append(m.group("name"))
        for m in _SOL_STORAGE_BLOCK_RE.finditer(text):
            body, _ = _match_delim(text, m.end() - 1, "{", "}")
            for sm in _SOL_STORAGE_STRUCT_RE.finditer(body):
                names.append(sm.group("name"))
    return names


def parse_impls(sources: list[SourceFile]) -> list[StylusImpl]:
    """Parse every ``#[public]``/``#[external]`` impl block and its methods."""
    impls: list[StylusImpl] = []
    for sf in sources:
        text = sf.text
        for hm in _IMPL_HEAD_RE.finditer(text):
            brace = text.find("{", hm.end())
            if brace == -1:
                continue
            body, _ = _match_delim(text, brace, "{", "}")
            impl = StylusImpl(
                impl_type=hm.group("name"),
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
                impl.fns.append(StylusFn(
                    name=fm.group("name"),
                    impl_type=impl.impl_type,
                    params=params.strip(),
                    body=fn_body,
                    is_pub=bool(fm.group("pub")),
                    is_payable=bool(_PAYABLE_RE.search(fm.group("attrs") or "")),
                    file=sf.path,
                    line=_line_of(text, body_base + fm.start()),
                ))
            impls.append(impl)
    return impls


def exported_functions(sources: list[SourceFile]) -> list[StylusFn]:
    """All ``pub`` methods across every ``#[public]``/``#[external]`` impl block."""
    out: list[StylusFn] = []
    for impl in parse_impls(sources):
        out.extend(fn for fn in impl.fns if fn.is_pub)
    return out


def cross_contract_calls(sources: list[SourceFile]) -> int:
    """Count of raw interop call sites (``call``/``delegate_call``/``static_call``/``RawCall``)."""
    return sum(len(_CALL_RE.findall(sf.text)) for sf in sources)


def has_reentrant_feature(program_dir: Path, sources: list[SourceFile]) -> bool:
    """True if the crate enables the stylus-sdk ``reentrant`` feature.

    The real signal lives in Cargo.toml (``features = ["reentrant"]``); a
    literal ``#[reentrant]`` marker in the source text is also honoured so the
    check is testable from source alone (e.g. single-file fixtures with no
    Cargo.toml on disk).
    """
    program_dir = Path(program_dir)
    for cargo in program_dir.rglob("Cargo.toml"):
        if "target" in cargo.parts:
            continue
        try:
            text = cargo.read_text(errors="replace")
        except OSError:
            continue
        if _REENTRANT_CARGO_RE.search(text):
            return True
    return bool(_REENTRANT_ATTR_RE.search(joined_text(sources)))
