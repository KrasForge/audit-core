"""Write-time secret scrubbing for everything audit-core puts on disk (AUDIT-202).

:mod:`audit_core.redact` guards the *outward* documents. It ran at p8, so an
RPC key or a mnemonic found in the target's ``.env`` had by then sat in
``p0_scoping/*.json`` and every artefact downstream of it, each of which is read
by an agent. This pass runs in the writer instead (:func:`audit_core.artifact_io.write_text`).

It is not simply :func:`redact.redact`, because intermediate artefacts are
evidence. Two of the outward rules match on shapes audits are full of:

* **any 64-hex value.** Storage slots, tx hashes, typehashes and code hashes all
  have a private key's shape. Here one is masked when it is *labelled* as a key,
  or when it is one of the target's own secrets.
* **``name = value``.** Quoted Solidity has that shape. Here the value must also
  look opaque.

Every rule keyed on a secret's distinctive form applies unchanged.

The target's own secrets are learned once from its ``.env*`` files and the
process environment and then masked by exact value wherever they turn up, which
is what catches a key no pattern would recognise.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path

from audit_core import redact as _r

MASK = "[REDACTED]"

#: Files whose content is prose or data. Generated source (``.sol``, ``.spec``,
#: ``.py``) is left alone: masking there changes what a test does.
SCRUBBED_SUFFIXES = frozenset(
    {".json", ".jsonl", ".md", ".sarif", ".txt", ".html", ".csv", ".log", ".corrupt"})

_SECRET_NAME = re.compile(
    r"(?i)(?:api|access|private|priv|secret|auth|signer|deployer|encryption)[_-]?key"
    r"|secret|mnemonic|seed[_-]?phrase|passw(?:or)?d|passphrase|(?:^|_)pk$"
    r"|(?:auth|access|bearer|bot|api)[_-]?token|(?:^|_)token$|_key$|^key$")
_URL_NAME = re.compile(r"(?i)rpc|url|endpoint|webhook|dsn")
_PLACEHOLDER = re.compile(
    r"(?i)^(?:<.*>|\$\{?.*|your[_-].*|x{4,}|\*+|change[_-]?me.*|example.*|todo.*|"
    r"0x0*|test|password|none|null|true|false)$")
_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX64 = re.compile(r"\b(?:0[xX])?[0-9a-fA-F]{64}\b")
#: A label that makes the 64-hex value right after it a key.
_KEY_LABEL = re.compile(
    r"(?i)(?:priv(?:ate)?[\s_-]*key|secret(?:[\s_-]*key)?|signer[\s_-]*key|"
    r"deployer[\s_-]*key|startBroadcast|vm\.(?:addr|sign|rememberKey)|\bpk)"
    r"[\s\"'`=:(,]*(?:is\s+|of\s+)?[\s\"'`=:(]*$")
_ASSIGN = re.compile(
    r"(?i)(\b[a-z0-9_]*(?:api[_-]?key|access[_-]?key|access[_-]?token|auth[_-]?token|"
    r"secret|private[_-]?key|passphrase|password|passwd)[a-z0-9_]*['\"]?\s*[=:]\s*['\"]?)"
    r"([A-Za-z0-9_\-+/=]{16,})(?![\w(.\[])")

#: Exact values to mask, longest first when applied.
_LEARNED: set[str] = set()
_learned_re: re.Pattern[str] | None = None


def _opaque(value: str) -> bool:
    """Whether *value* reads as key material rather than an identifier."""
    return (len(value) >= 16 and not _ADDRESS.match(value)
            and any(c.isdigit() for c in value) and any(c.isalpha() for c in value))


def _url_secrets(url: str) -> list[str]:
    """The parts of an endpoint URL that authenticate: userinfo, long path
    segments and query values. The host stays readable."""
    m = re.match(r"^[a-z]+://(?:([^/@\s]+)@)?[^/?\s]+([^?\s]*)(?:\?(\S*))?", url)
    if not m:
        return []
    parts = [m.group(1) or "", *(m.group(2) or "").split("/")]
    parts += [kv.partition("=")[2] for kv in (m.group(3) or "").split("&")]
    return [p for p in parts if len(p) >= 16 or (p and p == m.group(1))]


def secrets_in_env(pairs: Iterable[tuple[str, str]]) -> set[str]:
    """The secret values among ``NAME=value`` *pairs*. Pure."""
    out: set[str] = set()
    for name, value in pairs:
        value = value.strip().strip("'\"")
        if len(value) < 8 or _PLACEHOLDER.match(value) or _ADDRESS.match(value):
            continue
        if "://" in value:
            if _URL_NAME.search(name) or _SECRET_NAME.search(name):
                out.update(_url_secrets(value))
        elif _SECRET_NAME.search(name) and (
                " " in value or len(value) >= 12 or not value.isalpha()):
            out.add(value)
            if _HEX64.fullmatch(value):
                out.add(value[2:] if value[:2].lower() == "0x" else "0x" + value)
    return out


def _parse_env(text: str) -> list[tuple[str, str]]:
    pairs = []
    for line in text.splitlines():
        m = _ENV_LINE.match(line)
        if m:
            value = m.group(2)
            if value[:1] not in ("'", '"'):
                value = value.split(" #", 1)[0]
            pairs.append((m.group(1), value))
    return pairs


def learn_secrets(values: Iterable[str]) -> None:
    """Mask these exact values in every later artefact write."""
    global _learned_re
    before = len(_LEARNED)
    _LEARNED.update(v for v in values if v)
    if len(_LEARNED) != before:
        ordered = sorted(_LEARNED, key=len, reverse=True)
        _learned_re = re.compile("|".join(map(re.escape, ordered)), re.IGNORECASE)


def forget_secrets() -> None:
    """Drop everything learned. For tests."""
    global _learned_re
    _LEARNED.clear()
    _learned_re = None


def learn_target(repo: Path, environ: Mapping[str, str] | None = None) -> None:
    """Learn the secrets in *repo*'s ``.env*`` files and the environment.

    Called by both entry points as soon as the target is known, so it precedes
    the first artefact write. Only the root and one level down are read: that
    is where dotenv files live, and walking ``lib/`` for them is not worth it.
    """
    env = os.environ if environ is None else environ
    found = secrets_in_env(env.items())
    try:
        files = [*repo.glob(".env*"), *repo.glob("*/.env*")]
    except OSError:
        files = []
    for path in files:
        try:
            if path.is_file() and path.stat().st_size < 1_000_000:
                found |= secrets_in_env(
                    _parse_env(path.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    learn_secrets(found)


# ── the pass ────────────────────────────────────────────────────────────────

#: The outward rules keyed on a secret's own form.
_FORM_RULES = [
    (p, repl) for p, repl in _r._RULES
    if repl is not _r._mask_unless_bytes32_constant and not _r._is_heuristic(repl)
    # The unquoted "mnemonic: ..." rule eats to end of line, so prose such as
    # "mnemonic: not used by this target" would vanish. A real phrase is still
    # caught by the BIP-39 rule, and a labelled opaque value by `_ASSIGN`.
    and "seed[\\s_-]?phrase)(\\s*[=:]\\s*)([^'" not in p.pattern
]

#: Cheap reject for the common leaf: nothing a rule could match.
_HINT = re.compile(
    r"(?i)://|key|secret|token|passw|passphrase|mnemonic|seed|bearer|xox|xapp|akia|asia|"
    r"a3t|agpa|aida|aroa|aipa|anpa|anva|gh[pousr]_|aiza|eyj|sk[-_]|rk_|\d{8}:|"
    r"[0-9a-f]{64}|(?:\b[a-z]{3,8}\b[,\s]+){11}")


def _mask_hex(m: re.Match[str]) -> str:
    before = m.string[max(0, m.start() - 48):m.start()]
    return MASK if _KEY_LABEL.search(before) else m.group(0)


def scrub_text(text: str) -> str:
    """Mask the secrets in one string."""
    if _learned_re is not None:
        text = _learned_re.sub(MASK, text)
    if len(text) < 12 or not _HINT.search(text):
        return text
    for pattern, repl in _FORM_RULES:
        text = pattern.sub(repl, text)
    text = _ASSIGN.sub(
        lambda m: m.group(1) + MASK if _opaque(m.group(2)) else m.group(0), text)
    return _HEX64.sub(_mask_hex, text)


def _collect(node: object, name: str, out: dict[str, str]) -> None:
    """``{leaf: scrubbed leaf}`` for every string leaf that must change."""
    if isinstance(node, str):
        if node in out or len(node) < 8:
            return
        clean = scrub_text(node)
        # {"privateKey": "0x…"}: the label is the key, not in the leaf.
        if clean == node and _SECRET_NAME.search(name) and " " not in node and _opaque(node):
            clean = MASK
        if clean != node:
            out[node] = clean
    elif isinstance(node, dict):
        for key, value in node.items():
            _collect(value, str(key), out)
            _collect(key, "", out)
    elif isinstance(node, list):
        for value in node:
            _collect(value, name, out)


def _scrub_json(text: str) -> str | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    changes: dict[str, str] = {}
    _collect(data, "", changes)
    # Replaced in the serialised text, so the caller's own formatting survives.
    for old, new in sorted(changes.items(), key=lambda kv: -len(kv[0])):
        for ascii_only in (True, False):
            text = text.replace(json.dumps(old, ensure_ascii=ascii_only),
                                json.dumps(new, ensure_ascii=ascii_only))
    return text


def scrub_artifact(text: str, suffix: str) -> str:
    """Mask the secrets in one artefact's serialised *text*."""
    if suffix not in SCRUBBED_SUFFIXES:
        return text
    if suffix in (".json", ".sarif"):
        # Leaf by leaf: a multi-line rule run over raw JSON could match from one
        # field into the next and leave the document unparseable.
        clean = _scrub_json(text)
        if clean is not None:
            return clean
    if suffix == ".jsonl":
        return "".join((_scrub_json(ln) or scrub_text(ln)) if ln.strip() else ln
                       for ln in text.splitlines(keepends=True))
    return scrub_text(text)
