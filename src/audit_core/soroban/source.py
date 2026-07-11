"""Heuristic Rust source scanner for Soroban / Stellar contracts.

Full Rust parsing is out of scope; like the practical static analyzers in this
space, we recover the structures that matter for auditing a Soroban contract
with targeted regex passes and balanced-delimiter matching: ``#[contract]``
types, ``#[contractimpl]`` impl blocks and the functions they export, the
``Env`` handle each function takes, ``require_auth`` / ``require_auth_for_args``
authorization sites, tiered ``env.storage().{instance,persistent,temporary}()``
usage, ``update_current_contract_wasm`` upgrade sites, contract-event
publication, and cross-contract client / invoke calls.

The extracted model is intentionally shallow and lossy where Rust is ambiguous;
detectors treat every field as a hint, not ground truth.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.soroban.detectors import SourceFile

# Tiered storage accessors exposed by ``env.storage()``.
STORAGE_TIERS = ("instance", "persistent", "temporary")


@dataclass
class ContractFn:
    """One function recovered from a ``#[contractimpl]`` block."""

    name: str
    impl_type: str          # the type the impl block is for
    params: str             # raw parameter list text (between the parens)
    body: str               # brace-matched body text (without the outer braces)
    is_pub: bool            # exported (pub)
    has_env: bool           # takes an `Env` handle as a parameter
    requires_auth: bool     # calls require_auth / require_auth_for_args in body
    file: str
    line: int               # 1-indexed line of the fn keyword


@dataclass
class ContractImpl:
    """One ``#[contractimpl] impl <Type>`` block and its functions."""

    impl_type: str
    file: str
    line: int
    fns: list[ContractFn] = field(default_factory=list)


def load_contract(program_dir: Path) -> list[SourceFile]:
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


def is_soroban(sources: list[SourceFile]) -> bool:
    """True if the contract uses Soroban SDK markers."""
    for sf in sources:
        if "soroban_sdk" in sf.text or "#[contract]" in sf.text:
            return True
        if "#[contractimpl]" in sf.text or "#[contracttype]" in sf.text:
            return True
    return False


_CONTRACT_RE = re.compile(
    r"#\[contract\]\s*(?:#\[[^\]]*\]\s*)*pub\s+struct\s+(?P<name>\w+)"
)
_IMPL_HEAD_RE = re.compile(
    r"#\[contractimpl\]\s*impl\s+(?:<[^>]*>\s*)?(?P<name>\w+)"
)
_FN_HEAD_RE = re.compile(
    r"(?P<pub>pub\s+)?fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\("
)
_ENV_PARAM_RE = re.compile(r":\s*(?:&\s*)?Env\b")
_AUTH_RE = re.compile(r"\.\s*require_auth(?:_for_args)?\s*\(")
_STORAGE_TIER_RE = re.compile(
    r"storage\s*\(\s*\)\s*\.\s*(?P<tier>instance|persistent|temporary)\s*\("
)
_UPGRADE_RE = re.compile(r"update_current_contract_wasm\s*\(")
_EVENT_RE = re.compile(r"events\s*\(\s*\)\s*\.\s*publish\s*\(")
_CLIENT_NEW_RE = re.compile(r"(?P<client>\w+)\s*::\s*new\s*\(")
_INVOKE_RE = re.compile(r"invoke_contract\s*(?:::\s*<[^>]*>)?\s*\(")


def contract_names(sources: list[SourceFile]) -> list[str]:
    """Names of ``#[contract]`` structs across *sources*, in file order."""
    names: list[str] = []
    for sf in sources:
        for m in _CONTRACT_RE.finditer(sf.text):
            names.append(m.group("name"))
    return names


def parse_contract_impls(sources: list[SourceFile]) -> list[ContractImpl]:
    """Parse every ``#[contractimpl]`` block and the functions it exports."""
    impls: list[ContractImpl] = []
    for sf in sources:
        text = sf.text
        for hm in _IMPL_HEAD_RE.finditer(text):
            brace = text.find("{", hm.end())
            if brace == -1:
                continue
            body, _ = _match_delim(text, brace, "{", "}")
            impl = ContractImpl(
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
                impl.fns.append(ContractFn(
                    name=fm.group("name"),
                    impl_type=impl.impl_type,
                    params=params.strip(),
                    body=fn_body,
                    is_pub=bool(fm.group("pub")),
                    has_env=bool(_ENV_PARAM_RE.search(params)),
                    requires_auth=bool(_AUTH_RE.search(fn_body)),
                    file=sf.path,
                    line=_line_of(text, body_base + fm.start()),
                ))
            impls.append(impl)
    return impls


def exported_functions(sources: list[SourceFile]) -> list[ContractFn]:
    """All ``pub`` functions across every ``#[contractimpl]`` block."""
    out: list[ContractFn] = []
    for impl in parse_contract_impls(sources):
        out.extend(fn for fn in impl.fns if fn.is_pub)
    return out


def storage_tiers_used(sources: list[SourceFile]) -> list[str]:
    """Tiers referenced via ``env.storage().<tier>()``, in taxonomy order."""
    seen: set[str] = set()
    for sf in sources:
        for m in _STORAGE_TIER_RE.finditer(sf.text):
            seen.add(m.group("tier"))
    return [t for t in STORAGE_TIERS if t in seen]


def auth_sites(sources: list[SourceFile]) -> int:
    """Count of ``require_auth`` / ``require_auth_for_args`` call sites."""
    return sum(len(_AUTH_RE.findall(sf.text)) for sf in sources)


def has_upgrade(sources: list[SourceFile]) -> bool:
    """True if the contract calls ``update_current_contract_wasm``."""
    return any(_UPGRADE_RE.search(sf.text) for sf in sources)


def has_events(sources: list[SourceFile]) -> bool:
    """True if the contract publishes contract events."""
    return any(_EVENT_RE.search(sf.text) for sf in sources)


def cross_contract_calls(sources: list[SourceFile]) -> int:
    """Count of cross-contract call sites (generated clients + raw invoke)."""
    total = 0
    for sf in sources:
        total += len(_INVOKE_RE.findall(sf.text))
        for m in _CLIENT_NEW_RE.finditer(sf.text):
            if m.group("client").endswith("Client"):
                total += 1
    return total


# ── Phase 1 → Phase 2 signal extraction (#1268) ─────────────────────────────
#
# These helpers recover the five Soroban-specific signals that the Phase 2 trust
# boundaries (``trust_boundaries._boundaries_from_soroban_patterns``) and the
# environment-audit assumptions (``environment_audit._assumptions_from_soroban_
# fingerprint``) read but which no Phase 1 producer emitted, so the storage-TTL-
# exhaustion, panic/unwrap-DoS and missing-``require_auth`` boundaries could
# never fire. Every helper operates on the already-collected + scope-filtered
# ``SourceFile`` list a producer hands it, so it inherits scope filtering for
# free and stays gated on the caller's Soroban detection.

# Inline test module: strip so test-only unwrap()/panic! do not inflate counts.
_CFG_TEST_RE = re.compile(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{")

# Panic-family macros (each aborts the transaction on the failing path).
_PANIC_MACRO_RE = re.compile(r"\b(?:panic!|unreachable!|unimplemented!|todo!)\s*\(")
# unwrap-family: methods that panic on the None/Err case (unwrap_or* are safe —
# they supply a default — and are deliberately excluded).
_UNWRAP_RE = re.compile(r"\.\s*(?:unwrap|expect|unwrap_err|unwrap_unchecked)\s*\(")

# State-mutation / value-movement inside a #[contractimpl] fn body: storage
# writes, entry removal, and token movement. Used to decide whether an
# un-authorized public function is dangerous (missing require_auth).
_MUTATION_RE = re.compile(
    r"\.\s*set\s*\("
    r"|\.\s*remove\s*\("
    r"|\.\s*update\s*\("
    r"|\.\s*transfer(?:_from)?\s*\("
    r"|\.\s*(?:mint|burn|burn_from|clawback)\s*\("
)

# Value-movement mechanisms for attack_surface.valueFlows. Order matters: the
# most specific token op wins for a given line.
_VALUE_FLOW_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"invoke_contract\s*(?:::\s*<[^>]*>)?\s*\("), "cross-contract-invoke"),
    # A generated ``<Something>Client::new(...)`` instantiation is a call across
    # the trust boundary into an external contract (token clients included).
    (re.compile(r"\b\w*Client\s*::\s*new\s*\("), "cross-contract-invoke"),
    (re.compile(r"\.\s*transfer_from\s*\("), "token-transfer-from"),
    (re.compile(r"\.\s*transfer\s*\("), "token-transfer"),
    (re.compile(r"\.\s*mint\s*\("), "token-mint"),
    (re.compile(r"\.\s*burn_from\s*\("), "token-burn-from"),
    (re.compile(r"\.\s*burn\s*\("), "token-burn"),
    (re.compile(r"\.\s*clawback\s*\("), "token-clawback"),
]


def strip_test_modules(text: str) -> str:
    """Remove inline ``#[cfg(test)] mod <name> { ... }`` blocks, brace-matched so
    non-test code after an inline test module is preserved (mirrors the P1
    control-plane scanner's stripper)."""
    out: list[str] = []
    pos = 0
    for m in _CFG_TEST_RE.finditer(text):
        if m.start() < pos:
            continue
        out.append(text[pos:m.start()])
        depth, i = 0, m.end() - 1  # i at the opening '{'
        while i < len(text):
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        pos = i
    out.append(text[pos:])
    return "".join(out)


def storage_tier_counts(sources: list[SourceFile]) -> dict[str, int]:
    """Occurrence count of each ledger storage tier via ``env.storage().<tier>()``.

    Returns a dict with only the tiers actually used (``persistent`` /
    ``temporary`` / ``instance``), each mapped to its call-site count. Feeds the
    storage-TTL-exhaustion boundary and the Soroban storage assumptions.
    """
    counts: dict[str, int] = {}
    for sf in sources:
        for m in _STORAGE_TIER_RE.finditer(sf.text):
            tier = m.group("tier")
            counts[tier] = counts.get(tier, 0) + 1
    return {t: counts[t] for t in STORAGE_TIERS if t in counts}


def panic_unwrap_counts(sources: list[SourceFile]) -> tuple[int, int]:
    """Return ``(panic_count, unwrap_count)`` across non-test Soroban sources.

    ``panic_count`` counts panic-family macros (``panic!`` / ``unreachable!`` /
    ``unimplemented!`` / ``todo!``); ``unwrap_count`` counts panicking
    ``.unwrap()`` / ``.expect()`` / ``.unwrap_err()`` / ``.unwrap_unchecked()``
    calls. Any of these reachable from untrusted input is a DoS surface.
    """
    panics = 0
    unwraps = 0
    for sf in sources:
        text = strip_test_modules(sf.text)
        panics += len(_PANIC_MACRO_RE.findall(text))
        unwraps += len(_UNWRAP_RE.findall(text))
    return panics, unwraps


def missing_auth_functions(sources: list[SourceFile]) -> list[str]:
    """Names of exported ``#[contractimpl]`` functions that mutate state / move
    value but never call ``require_auth`` / ``require_auth_for_args``.

    Order-preserving and de-duplicated. Feeds the missing-``require_auth`` trust
    boundary. Conservative by construction: a function whose authorization is
    delegated to a helper it calls will show up here (false positive) rather than
    a dangerous function being missed — matching the detector-pack posture.
    """
    out: list[str] = []
    seen: set[str] = set()
    for impl in parse_contract_impls(sources):
        for fn in impl.fns:
            if not fn.is_pub or fn.requires_auth:
                continue
            if not _MUTATION_RE.search(fn.body):
                continue
            if fn.name in seen:
                continue
            seen.add(fn.name)
            out.append(fn.name)
    return out


def value_flow_sites(sources: list[SourceFile]) -> list[dict]:
    """Value-movement sites across the Soroban sources.

    Each entry is ``{"mechanism", "function", "file", "line"}``; ``mechanism`` is
    one of ``cross-contract-invoke`` / ``token-transfer`` / ``token-transfer-from``
    / ``token-mint`` / ``token-burn`` / ``token-burn-from`` / ``token-clawback``.
    The ``cross-contract-invoke`` mechanism is what unblocks the Phase 2
    cross-contract-invoke trust boundary.
    """
    flows: list[dict] = []
    for sf in sources:
        text = strip_test_modules(sf.text)
        lines = text.splitlines()
        for idx, line in enumerate(lines):
            stripped = line.lstrip()
            if stripped.startswith("//"):
                continue
            for pattern, mechanism in _VALUE_FLOW_PATTERNS:
                if pattern.search(line):
                    flows.append({
                        "mechanism": mechanism,
                        "function": _enclosing_fn_name(lines, idx),
                        "file": sf.path,
                        "line": idx + 1,
                    })
                    break  # one (most-specific) mechanism per line
    return flows


def _enclosing_fn_name(lines: list[str], line_idx: int) -> str:
    """Walk backwards to the nearest ``fn <name>`` declaration."""
    for i in range(line_idx, -1, -1):
        m = re.search(r"\bfn\s+(\w+)", lines[i])
        if m:
            return m.group(1)
    return "<unknown>"
