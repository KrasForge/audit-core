"""Heuristic Rust source scanner for Anchor / native Solana programs.

Full Rust parsing is out of scope; like the practical static analyzers in this
space, we recover the structures that matter for auditing with targeted regex
passes: ``declare_id!``, ``#[derive(Accounts)]`` structs and their
``#[account(...)]`` constraints, ``#[program]`` instruction handlers, and PDA
derivations. A best-effort fallback recognises non-Anchor native programs so a
partial fingerprint is still produced.

The extracted model is intentionally shallow and lossy where Rust is ambiguous;
detectors treat every field as a hint, not ground truth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.solana.detectors import SourceFile

# Account wrapper types that already imply an owner/type check by construction.
_TYPED_WRAPPERS = ("Account", "Program", "Signer", "SystemAccount", "Sysvar")
# Wrappers that skip Anchor's checks and put the burden on manual validation.
_UNCHECKED_WRAPPERS = ("UncheckedAccount", "AccountInfo")


@dataclass
class AccountField:
    name: str
    wrapper: str = ""          # Account / Signer / UncheckedAccount / ...
    inner: str = ""            # e.g. Vault for Account<'info, Vault>
    is_signer: bool = False
    is_mut: bool = False
    is_init: bool = False
    is_unchecked: bool = False
    has_one: list[str] = field(default_factory=list)
    seeds: str = ""            # raw seeds expression, if any
    has_bump: bool = False
    owner_checked: bool = False
    address_checked: bool = False
    is_close: bool = False
    constraints: list[str] = field(default_factory=list)
    # Keys named by Anchor's SPL constraints ``token::authority = x`` /
    # ``associated_token::authority = x``: the token account must be owned by x.
    token_authority: list[str] = field(default_factory=list)


@dataclass
class AccountsStruct:
    name: str
    file: str
    line: int
    fields: list[AccountField] = field(default_factory=list)


@dataclass
class InstructionFn:
    name: str
    accounts_struct: str
    args: str
    file: str
    line: int


@dataclass
class Pda:
    account: str
    struct: str
    seeds: str
    has_bump: bool
    source: str  # "constraint" or "find_program_address"


def load_program(program_dir: Path) -> list[SourceFile]:
    """Read every ``.rs`` file under *program_dir*, skipping build output."""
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


def find_program_id(sources: list[SourceFile]) -> str:
    """Return the id from ``declare_id!("...")`` if present."""
    for sf in sources:
        m = re.search(r'declare_id!\s*\(\s*"([^"]+)"', sf.text)
        if m:
            return m.group(1)
    return ""


def is_anchor(sources: list[SourceFile]) -> bool:
    """True if the program uses Anchor markers."""
    for sf in sources:
        if "#[program]" in sf.text or "#[derive(Accounts)]" in sf.text:
            return True
        if "anchor_lang" in sf.text:
            return True
    return False


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _parse_account_attr(attr: str) -> dict:
    """Parse the inside of an ``#[account(...)]`` attribute into flags."""
    out: dict = {
        "is_mut": False,
        "is_init": False,
        "seeds": "",
        "has_bump": False,
        "has_one": [],
        "owner_checked": False,
        "address_checked": False,
        "is_close": False,
        "is_signer": False,
        "constraints": [],
        "token_authority": [],
    }
    if re.search(r"\bmut\b", attr):
        out["is_mut"] = True
    if re.search(r"\binit(_if_needed)?\b", attr):
        out["is_init"] = True
        out["is_mut"] = True
    if re.search(r"\bsigner\b", attr):
        out["is_signer"] = True
    m = re.search(r"seeds\s*=\s*\[(.*?)\]", attr, re.DOTALL)
    if m:
        out["seeds"] = m.group(1).strip()
    if re.search(r"\bbump\b", attr):
        out["has_bump"] = True
    for ho in re.findall(r"has_one\s*=\s*(\w+)", attr):
        out["has_one"].append(ho)
    if re.search(r"\bowner\s*=", attr):
        out["owner_checked"] = True
    if re.search(r"\baddress\s*=", attr):
        out["address_checked"] = True
    if re.search(r"\bclose\s*=", attr):
        out["is_close"] = True
    for c in re.findall(r"constraint\s*=\s*([^,]+)", attr):
        out["constraints"].append(c.strip())
    # Anchor's SPL token constraints link a token account to its authority just
    # as has_one does, but only ``constraint =`` expressions were collected, so
    # an idiomatic ``token::authority = authority`` read as "not linked to the
    # signer" in solana.missing-constraint.
    for ta in re.findall(r"\b(?:associated_)?token\s*::\s*authority\s*=\s*(\w+)", attr):
        out["token_authority"].append(ta)
    return out


# Doc comments are matched line-bounded ([^\n]*) so DOTALL (needed for
# multi-line #[account(...)] attributes and types) cannot let a `///` line
# swallow the field that follows it. Doc comments may appear before or after
# the attribute.
_FIELD_RE = re.compile(
    r"(?:///[^\n]*\n\s*)*"
    r"(?:#\[account\((?P<attr>.*?)\)\]\s*)?"
    r"(?:///[^\n]*\n\s*)*"
    # Type capture is bracket-aware so a generic like Account<'info, Vault>
    # (whose comma is inside <>) is not truncated at that inner comma.
    r"pub\s+(?P<name>\w+)\s*:\s*(?P<ty>(?:[^,}<]|<[^>]*>)+)",
    re.DOTALL,
)


def _parse_wrapper(ty: str) -> tuple[str, str]:
    """Return (wrapper, inner) from a field type like ``Account<'info, Vault>``."""
    ty = ty.strip()
    m = re.match(r"(\w+)\s*<[^,>]*,\s*([\w:]+)", ty)
    if m:
        return m.group(1), m.group(2).split("::")[-1]
    m = re.match(r"(\w+)\s*<", ty)
    if m:
        return m.group(1), ""
    m = re.match(r"(\w+)", ty)
    if m:
        return m.group(1), ""
    return "", ""


def parse_accounts_structs(sources: list[SourceFile]) -> list[AccountsStruct]:
    """Parse every ``#[derive(Accounts)]`` struct and its fields."""
    structs: list[AccountsStruct] = []
    struct_re = re.compile(
        r"#\[derive\([^)]*\bAccounts\b[^)]*\)\]\s*"
        r"pub\s+struct\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\{(?P<body>.*?)\n\}",
        re.DOTALL,
    )
    for sf in sources:
        for m in struct_re.finditer(sf.text):
            struct = AccountsStruct(
                name=m.group("name"),
                file=sf.path,
                line=_line_of(sf.text, m.start()),
            )
            body = m.group("body")
            for fm in _FIELD_RE.finditer(body):
                wrapper, inner = _parse_wrapper(fm.group("ty"))
                fld = AccountField(name=fm.group("name"), wrapper=wrapper, inner=inner)
                fld.is_unchecked = wrapper in _UNCHECKED_WRAPPERS
                if wrapper == "Signer":
                    fld.is_signer = True
                attr = fm.group("attr")
                if attr:
                    flags = _parse_account_attr(attr)
                    fld.is_mut = flags["is_mut"]
                    fld.is_init = flags["is_init"]
                    fld.is_signer = fld.is_signer or flags["is_signer"]
                    fld.seeds = flags["seeds"]
                    fld.has_bump = flags["has_bump"]
                    fld.has_one = flags["has_one"]
                    fld.owner_checked = flags["owner_checked"]
                    fld.address_checked = flags["address_checked"]
                    fld.is_close = flags["is_close"]
                    fld.constraints = flags["constraints"]
                    fld.token_authority = flags["token_authority"]
                struct.fields.append(fld)
            structs.append(struct)
    return structs


def parse_instructions(sources: list[SourceFile]) -> list[InstructionFn]:
    """Parse ``#[program]`` module instruction handlers."""
    out: list[InstructionFn] = []
    prog_re = re.compile(r"#\[program\]\s*pub\s+mod\s+\w+\s*\{(?P<body>.*)\n\}", re.DOTALL)
    fn_re = re.compile(
        r"pub\s+fn\s+(?P<name>\w+)\s*\(\s*ctx\s*:\s*Context\s*<\s*(?P<accts>\w+)"
        r"[^>]*>\s*(?P<args>(?:,[^)]*)?)\)",
        re.DOTALL,
    )
    for sf in sources:
        pm = prog_re.search(sf.text)
        scope = pm.group("body") if pm else sf.text
        base = pm.start() if pm else 0
        for fm in fn_re.finditer(scope):
            out.append(InstructionFn(
                name=fm.group("name"),
                accounts_struct=fm.group("accts"),
                args=fm.group("args").lstrip(", ").strip(),
                file=sf.path,
                line=_line_of(sf.text, base + fm.start()),
            ))
    return out


def parse_pdas(structs: list[AccountsStruct], sources: list[SourceFile]) -> list[Pda]:
    """Collect PDA derivations from account constraints and explicit calls."""
    pdas: list[Pda] = []
    for st in structs:
        for fld in st.fields:
            if fld.seeds:
                pdas.append(Pda(fld.name, st.name, fld.seeds, fld.has_bump, "constraint"))
    call_re = re.compile(
        r"(?:Pubkey::)?find_program_address\s*\(\s*&?\[(?P<seeds>.*?)\]",
        re.DOTALL,
    )
    for sf in sources:
        for m in call_re.finditer(sf.text):
            pdas.append(Pda("", "", m.group("seeds").strip(), True, "find_program_address"))
    return pdas


def find_native_handlers(sources: list[SourceFile]) -> list[InstructionFn]:
    """Best-effort recovery of instruction handlers for non-Anchor programs.

    Looks for an ``entrypoint!``/``process_instruction`` shape and records any
    ``process_*`` / handler functions plus the variants of an instruction enum
    match, so a partial fingerprint is still produced.
    """
    out: list[InstructionFn] = []
    fn_re = re.compile(r"(?:pub\s+)?fn\s+(?P<name>process_\w+|handler\w*)\s*\(", re.DOTALL)
    for sf in sources:
        for fm in fn_re.finditer(sf.text):
            out.append(InstructionFn(
                name=fm.group("name"),
                accounts_struct="",
                args="",
                file=sf.path,
                line=_line_of(sf.text, fm.start()),
            ))
    return out
