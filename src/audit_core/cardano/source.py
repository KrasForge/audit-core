"""Heuristic Aiken source scanner for Cardano eUTXO validators.

Full Aiken parsing (and UPLC compilation) is out of scope; like the practical
static analyzers in this space, we recover the structures that matter for
auditing an Aiken program with targeted regex passes and balanced-delimiter
matching: ``validator name(<params>) { ... }`` blocks and the purpose-named
handler functions they contain (``spend``/``mint``/``withdraw``/``publish``/
``vote``, each a pure predicate over some slice of
``(datum, redeemer, self: Transaction)``), free-standing ``fn``/``pub fn``
library functions, ``type``/``pub type`` declarations (records, sum types, and
aliases -- the Datum/Redeemer shapes a validator trusts), and ``use`` imports.

Aiken's eUTXO handler purposes are a fundamentally different bug surface from
an account-based ``fn transfer(&mut self, ...)``: a validator has no implicit
``msg.sender`` and no mutable contract storage. Every fact a handler needs --
who signed, what value moves where, whether a UTXO continues into a new one --
must be recovered by hand from the ``Transaction`` the ledger hands the
validator. The extracted model is intentionally shallow and lossy where Aiken
is ambiguous; detectors treat every field as a hint, not ground truth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.cardano.detectors import SourceFile

# The eUTXO script purposes a validator handler may implement. ("propose" also
# exists for Conway-era governance proposals but is out of scope here -- the
# five purposes below are the ones actually exercised in the wild today.)
VALIDATOR_PURPOSES = ("spend", "mint", "withdraw", "publish", "vote")


@dataclass
class AikenFn:
    """One function recovered from the source: a validator handler (its
    ``purpose`` is one of :data:`VALIDATOR_PURPOSES`) or a free-standing
    ``fn``/``pub fn`` library function (``purpose`` is ``""``)."""

    name: str
    purpose: str        # spend/mint/withdraw/publish/vote, or "" for a plain fn
    validator: str        # enclosing validator name, or "" for a top-level fn
    params: str             # raw parameter list text (between the parens)
    body: str                # brace-matched body text (without the outer braces)
    is_pub: bool               # exported: a handler, or an explicit `pub fn`
    file: str
    line: int                   # 1-indexed line of the fn/handler name


@dataclass
class AikenValidator:
    """One ``validator name(<params>) { ... }`` block and its handlers."""

    name: str
    params: str     # validator-level compile-time parameters (raw text)
    file: str
    line: int
    handlers: list[AikenFn] = field(default_factory=list)


@dataclass
class AikenType:
    """One ``type``/``pub type`` declaration."""

    name: str
    is_pub: bool
    is_alias: bool    # `type Foo = Bar` vs. a record/sum-type `{ ... }` block
    body: str          # raw body text (constructors/fields, or the alias target)
    file: str
    line: int


@dataclass
class AikenUse:
    """One ``use path.{items} as alias`` import statement."""

    path: str
    items: list[str]
    alias: str
    file: str
    line: int


def load_program(program_dir: Path) -> list[SourceFile]:
    """Read every ``.ak`` file under *program_dir*, skipping build output."""
    program_dir = Path(program_dir)
    sources: list[SourceFile] = []
    for path in sorted(program_dir.rglob("*.ak")):
        parts = set(path.parts)
        if "build" in parts or ".git" in parts:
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


# Markers that a directory/tree carries Aiken source (as opposed to being
# empty or belonging to some other language).
_AIKEN_MARKER_RE = re.compile(r"\bvalidator\s+\w+|\buse\s+aiken/|\buse\s+cardano/")

_VALIDATOR_HEAD_RE = re.compile(
    r"\bvalidator\s+(?P<name>[A-Za-z_]\w*)\s*(?:\((?P<params>[^)]*)\))?\s*\{"
)
# A handler head inside a validator body: the new (Aiken >= 1.1) bare-name
# form `spend(...)` or the older `fn spend(...)` single-purpose form. The
# negative lookbehind keeps this from matching a call like `foo.mint(...)` or
# an identifier that merely ends in a purpose word (`withdraw_rewards(`).
_HANDLER_HEAD_RE = re.compile(
    r"(?<![.\w])(?:pub\s+)?(?:fn\s+)?"
    r"(?P<purpose>spend|mint|withdraw|publish|vote)\s*\("
)
_FN_HEAD_RE = re.compile(
    r"(?P<pub>\bpub\s+)?\bfn\s+(?P<name>[A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\("
)
_TYPE_HEAD_RE = re.compile(
    r"(?P<pub>\bpub\s+)?\btype\s+(?P<name>[A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*"
    r"(?:=\s*(?P<alias>[^\n]+)|(?P<brace>\{))"
)
_USE_RE = re.compile(
    r"^\s*use\s+(?P<path>[\w/]+)(?:\.\{(?P<items>[^}]*)\})?(?:\s+as\s+(?P<alias>\w+))?",
    re.MULTILINE,
)

# expect / when-is / if guard constructs -- Aiken's control-flow, used as the
# language-native "did this function check something" signal (Aiken has no
# `for`/`while` loop; iteration is `list.*` combinators or `when xs is` list-
# cons recursion, see the dos-griefing / unbounded-datum detectors).
EXPECT_RE = re.compile(r"\bexpect\b")
WHEN_IS_RE = re.compile(r"\bwhen\b[^\n{]*\bis\s*\{")
IF_RE = re.compile(r"\bif\b")

# A manually-implemented upgrade / governance-swap signal: Plutus scripts are
# immutable once an address is derived from their hash, so "upgradeability" on
# Cardano is always a hand-rolled pattern -- a parameterized validator whose
# trusted script hash / policy id / admin credential can be swapped out.
UPGRADE_SIGNAL_RE = re.compile(
    r"\b(set_admin|new_script_hash|new_policy_id|update_authority|migrate|"
    r"upgrade_to|governance_token|admin_credential)\b",
    re.IGNORECASE,
)


def is_aiken(sources: list[SourceFile]) -> bool:
    """True if the program carries Aiken markers."""
    for sf in sources:
        if _AIKEN_MARKER_RE.search(sf.text):
            return True
    return False


def _validator_spans(text: str) -> list[tuple[int, int]]:
    """Start/end offsets of every ``validator ... { ... }`` block in *text*."""
    spans: list[tuple[int, int]] = []
    for hm in _VALIDATOR_HEAD_RE.finditer(text):
        brace = hm.end() - 1
        _, end = _match_delim(text, brace, "{", "}")
        spans.append((hm.start(), end))
    return spans


def parse_validators(sources: list[SourceFile]) -> list[AikenValidator]:
    """Parse every ``validator name(<params>) { ... }`` block and its handlers."""
    validators: list[AikenValidator] = []
    for sf in sources:
        text = sf.text
        for hm in _VALIDATOR_HEAD_RE.finditer(text):
            brace = hm.end() - 1
            body, _ = _match_delim(text, brace, "{", "}")
            validator = AikenValidator(
                name=hm.group("name"),
                params=(hm.group("params") or "").strip(),
                file=sf.path,
                line=_line_of(text, hm.start()),
            )
            body_base = brace + 1
            for pm in _HANDLER_HEAD_RE.finditer(body):
                paren_open = pm.end() - 1
                params, after_params = _match_delim(body, paren_open, "(", ")")
                fn_brace = body.find("{", after_params)
                semi = body.find(";", after_params)
                if fn_brace == -1 or (semi != -1 and semi < fn_brace):
                    continue  # signature with no body
                fn_body, _ = _match_delim(body, fn_brace, "{", "}")
                validator.handlers.append(AikenFn(
                    name=pm.group("purpose"),
                    purpose=pm.group("purpose"),
                    validator=validator.name,
                    params=params.strip(),
                    body=fn_body,
                    is_pub=True,
                    file=sf.path,
                    line=_line_of(text, body_base + pm.start()),
                ))
            validators.append(validator)
    return validators


def handler_functions(sources: list[SourceFile]) -> list[AikenFn]:
    """Every validator handler (spend/mint/withdraw/publish/vote) across *sources*."""
    out: list[AikenFn] = []
    for v in parse_validators(sources):
        out.extend(v.handlers)
    return out


def library_functions(sources: list[SourceFile]) -> list[AikenFn]:
    """Free-standing ``fn``/``pub fn`` definitions outside any validator block."""
    out: list[AikenFn] = []
    for sf in sources:
        text = sf.text
        spans = _validator_spans(text)

        def _inside_validator(pos: int, _spans: list[tuple[int, int]] = spans) -> bool:
            return any(s <= pos < e for s, e in _spans)

        for fm in _FN_HEAD_RE.finditer(text):
            if _inside_validator(fm.start()):
                continue
            paren_open = fm.end() - 1
            params, after_params = _match_delim(text, paren_open, "(", ")")
            fn_brace = text.find("{", after_params)
            if fn_brace == -1:
                continue
            fn_body, _ = _match_delim(text, fn_brace, "{", "}")
            out.append(AikenFn(
                name=fm.group("name"),
                purpose="",
                validator="",
                params=params.strip(),
                body=fn_body,
                is_pub=bool(fm.group("pub")),
                file=sf.path,
                line=_line_of(text, fm.start()),
            ))
    return out


def all_functions(sources: list[SourceFile]) -> list[AikenFn]:
    """Every validator handler plus every library function, in source order."""
    return handler_functions(sources) + library_functions(sources)


def parse_types(sources: list[SourceFile]) -> list[AikenType]:
    """Parse every ``type``/``pub type`` declaration (records, sum types, aliases)."""
    out: list[AikenType] = []
    for sf in sources:
        text = sf.text
        for tm in _TYPE_HEAD_RE.finditer(text):
            if tm.group("brace"):
                brace = tm.end() - 1
                body, _ = _match_delim(text, brace, "{", "}")
                is_alias = False
            else:
                body = (tm.group("alias") or "").strip()
                is_alias = True
            out.append(AikenType(
                name=tm.group("name"),
                is_pub=bool(tm.group("pub")),
                is_alias=is_alias,
                body=body,
                file=sf.path,
                line=_line_of(text, tm.start()),
            ))
    return out


def parse_uses(sources: list[SourceFile]) -> list[AikenUse]:
    """Parse every ``use path.{items} as alias`` import statement."""
    out: list[AikenUse] = []
    for sf in sources:
        text = sf.text
        for um in _USE_RE.finditer(text):
            items_raw = um.group("items") or ""
            items = [i.strip() for i in items_raw.split(",") if i.strip()]
            out.append(AikenUse(
                path=um.group("path"),
                items=items,
                alias=um.group("alias") or "",
                file=sf.path,
                line=_line_of(text, um.start()),
            ))
    return out
