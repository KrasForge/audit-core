"""Phase 1 — structured value custody: the ledgers, not a caption. (#3323)

``value-flow.json`` is the natural source for *where does this contract hold
value*, the fact a solvency property, a lane briefing and the economic model all
need. What it emitted was prose::

    "valueCustody": {
      "direct": ["contracts/TransactionManager.sol (bridge custody: relayer)"],
      "external": [], "accountingOnly": []
    }

A file path and a guessed role. No consumer can act on it: it does not name
``routerBalances``, it does not say which token, and "relayer" is a category
guess rather than an extracted fact. That is why the structural invariant
families re-derive value-holding state from the declarations instead of reading
this artifact, and why the lane briefings had to be hand-written.

This module emits the **structure alongside the label** — the prose stays for the
human reader, the ledgers are added for everything else:

* each ledger with its declared type, its key path (``holder`` → ``asset`` →
  amount), its file and line, and the functions that **credit** and **debit** it;
* the custodied assets, split by kind, each with the evidence that selected it.

Most of this is re-exposing work already done. ``value_holding_names`` selects
the ledgers by type, and the credit/debit walk is the same one
``value_flow_completeness`` performs for its inflow/outflow facts — it was simply
never surfaced in a form a consumer could read.

**A ledger with no credit or debit site is still emitted**, with empty lists.
Dropping it would make "this ledger is never written" — a real finding — look
identical to "there is no such ledger".
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from itertools import chain

from audit_core.phases.p3_automated_triage._solparse import (
    blank_member_bodies,
)
from audit_core.phases.p3_automated_triage.stuck_value_scan import (
    _mapping_holds_value,
    value_struct_names,
    value_struct_names_across,
)

#: `mapping(K => V) [visibility] name;`, including the nested form. Captures the
#: whole declaration so the key path can be read back off it.
#:
#: The leaf type is captured, not pinned to `uint`/`int`. Requiring a numeric
#: leaf made `mapping(id => Position)` / `mapping(user => Account)` — the
#: standard shape once a ledger carries more than one number per key —
#: completely invisible, and a real staking target kept its entire accounting
#: model in one of them. Resolved against the struct's own members by
#: `value_struct_names`; a `mapping(address => bool)` still does not count.
#: (#3626)
_MAPPING_DECL = re.compile(
    r"\bmapping\s*\(\s*([\w.]+)\s*=>\s*"
    r"(?:mapping\s*\(\s*([\w.]+)\s*=>\s*)?"
    r"([\w.]+)\s*(?:\[\s*\])?\s*\)\s*\)?\s*"
    r"(?:public|internal|private)?\s*(?:immutable\s+)?(\w+)\s*;",
)
#: A scalar value holder: `uint256 [visibility] totalDeposits;`
#:
#: Visibility is OPTIONAL, and the local-versus-state question is answered
#: structurally by `blank_member_bodies` at the call site instead. Requiring the
#: keyword made a default-visibility contract report an empty `ledgers` list —
#: on a share-accounting staking target that removed the subject of the audit's
#: central bug class. The same defect had two independent copies; the other was
#: in `stuck_value_scan`. (#3625)
_SCALAR_DECL = re.compile(
    r"(?:^|(?<=[;{}]))\s*\b(uint\d*|int\d*)\s+"
    r"(?:(?:public|internal|private)\s+)?(?:immutable\s+)?(\w+)\s*(?:=[^;]*)?;",
    re.MULTILINE,
)
_FUNC_DECL = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{")

#: An ERC20 the *caller* selects, rather than one the contract fixes. This is the
#: distinction that decides whether the weird-token surface is attacker-chosen.
_CALLER_ASSET_PARAM = re.compile(
    r"\baddress\s+(?:calldata\s+|memory\s+)?(\w*(?:[Aa]sset|[Tt]oken)\w*)\b",
)
_FIXED_ASSET_DECL = re.compile(
    r"\b(?:IERC20|IERC20Metadata|ERC20)\s+(?:public|internal|private)?\s*"
    r"(?:immutable\s+)?(\w+)\s*[;=]",
)
_NATIVE_EVIDENCE = re.compile(r"\bpayable\b|\bmsg\.value\b|\breceive\s*\(\s*\)")


@dataclass(frozen=True, slots=True)
class Ledger:
    """One value-holding state variable, with everything a consumer needs."""

    name: str = ""
    type: str = ""
    keyPath: tuple[str, ...] = ()
    file: str = ""
    line: int = 0
    creditSites: tuple[str, ...] = ()
    debitSites: tuple[str, ...] = ()
    #: Functions that assign the variable outright, rather than accumulating into
    #: it. Without this a plain `state_lastBatchNonces[token] = nonce` counted as
    #: neither a credit nor a debit, so the artefact called a variable written on
    #: every batch "never written". (#3311)
    writeSites: tuple[str, ...] = ()

    @property
    def classification(self) -> str:
        """What this variable actually is, from how the code writes it.

        Type selection alone cannot tell an accounting ledger from any other
        uint-keyed mapping, and calling both "ledger" mislabelled a bridge's
        replay nonces as its value surface while ``valueCustody.direct`` sat
        empty — the reader was pointed at the two variables that hold no value
        and away from the tokens the contract actually custodies.

        Value accounting is credited *and* debited: value goes in and comes out.
        Something only ever assigned, never accumulated, is a counter or a
        config. Something never written at all is the pre-existing
        unwritten-ledger finding, kept as its own class. (#3311)
        """
        if self.creditSites and self.debitSites:
            return "value-ledger"
        if not self.creditSites and not self.debitSites and not self.writeSites:
            return "unwritten"
        return "counter-or-config"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.type,
            "keyPath": list(self.keyPath),
            "file": self.file,
            "line": self.line,
            "creditSites": list(self.creditSites),
            "debitSites": list(self.debitSites),
            "writeSites": list(self.writeSites),
            "classification": self.classification,
        }


@dataclass(frozen=True, slots=True)
class CustodiedAsset:
    """A kind of value the contract holds, and what selected it."""

    kind: str = ""          # erc20 | native
    selector: str = ""      # "caller-supplied assetId" | a fixed state var name
    evidence: str = ""

    def to_dict(self) -> dict:
        return {"kind": self.kind, "selector": self.selector,
                "evidence": self.evidence}


def _blank_comments(text: str) -> str:
    """Blank comments while preserving every offset, so lines stay true."""
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _brace_block(text: str, start: int) -> str:
    depth = 0
    for i in range(start, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1: i]
    return text[start + 1:]


def _key_path(outer: str, inner: str | None) -> tuple[str, ...]:
    """Name the mapping keys by what they are, not by their Solidity type.

    ``mapping(address => mapping(address => uint256))`` is ``holder → asset``,
    which is the fact a consumer wants; ``address → address`` is not.
    """
    if inner:
        return ("holder", "asset" if inner == "address" else inner)
    return ("holder",) if outer == "address" else (outer,)


@dataclass  # mutable builder: accumulated per file by `extract_custody`
class _Acc:
    ledgers: dict[str, Ledger] = field(default_factory=dict)
    assets: list[CustodiedAsset] = field(default_factory=list)


def find_ledgers(
    text: str, rel_path: str, *, extra_structs: Iterable[str] = (),
) -> list[Ledger]:
    """Ledger declarations plus the functions that credit and debit each. Pure.

    Credit is ``ledger[...] += x`` or ``= <expr including the ledger>``; debit is
    ``-=``. A function that both credits and debits appears in both lists, which
    is accurate: ``fulfill`` genuinely does both.

    *extra_structs* carries value-holding struct names declared in OTHER files,
    so ``mapping(address => DepositInfo) deposits`` still resolves when
    ``DepositInfo`` lives in the imported interface. (#3766)
    """
    src = _blank_comments(text)
    # Contract scope only, for the scalar pass: without a mandatory visibility
    # keyword a local `uint256 amount = x;` reads exactly like a state variable.
    # Length-preserving, so `_line_of(scoped, …)` gives the real line. (#3625)
    scoped = blank_member_bodies(src)

    structs = value_struct_names(src) | set(extra_structs)

    decls: list[tuple[str, str, tuple[str, ...], int]] = []
    for m in _MAPPING_DECL.finditer(src):
        outer, inner, leaf, name = m.group(1), m.group(2), m.group(3), m.group(4)
        if not _mapping_holds_value(leaf, structs):
            continue   # mapping(K => bool) / (K => address): not a ledger
        declared = (
            f"mapping({outer} => mapping({inner} => {leaf}))"
            if inner else f"mapping({outer} => {leaf})"
        )
        decls.append((name, declared, _key_path(outer, inner), _line_of(src, m.start())))
    for m in _SCALAR_DECL.finditer(scoped):
        decls.append((m.group(2), m.group(1), (), _line_of(scoped, m.start())))

    credits: dict[str, list[str]] = {}
    debits: dict[str, list[str]] = {}
    writes: dict[str, list[str]] = {}
    for fm in _FUNC_DECL.finditer(src):
        fname = fm.group(1)
        body = _brace_block(src, fm.end() - 1)
        for name, _t, _k, _ln in decls:
            esc = re.escape(name)
            subscript = r"\s*(?:\[[^\]]*\]\s*)*"
            if re.search(rf"\b{esc}\b{subscript}\+=", body):
                credits.setdefault(name, []).append(fname)
            if re.search(rf"\b{esc}\b{subscript}-=", body):
                debits.setdefault(name, []).append(fname)
            # `x = x + y` / `x = f(x)` — an assignment that reads the ledger back
            # is a credit; one that does not is a reset, which is a debit.
            for am in re.finditer(rf"\b{esc}\b{subscript}=(?!=)([^;]*);", body):
                rhs = am.group(1)
                if re.search(rf"\b{esc}\b", rhs):
                    credits.setdefault(name, []).append(fname)
                elif rhs.strip() in {"0", "0;"}:
                    debits.setdefault(name, []).append(fname)
                else:
                    # An outright assignment: neither accumulating into the
                    # variable nor clearing it. Recording it is what separates
                    # "written, but not accounting" from "never written at all".
                    writes.setdefault(name, []).append(fname)

    out: list[Ledger] = []
    for name, declared, keys, line in decls:
        out.append(Ledger(
            name=name, type=declared, keyPath=keys, file=rel_path, line=line,
            creditSites=tuple(dict.fromkeys(credits.get(name, []))),
            debitSites=tuple(dict.fromkeys(debits.get(name, []))),
            writeSites=tuple(dict.fromkeys(writes.get(name, []))),
        ))
    return out


def find_custodied_assets(text: str) -> list[CustodiedAsset]:
    """What kind of value the contract holds, and the evidence for each. Pure."""
    src = _blank_comments(text)
    out: list[CustodiedAsset] = []

    caller_chosen = sorted({
        m.group(1) for fm in _FUNC_DECL.finditer(src)
        for m in _CALLER_ASSET_PARAM.finditer(fm.group(2))
    })
    if caller_chosen:
        out.append(CustodiedAsset(
            kind="erc20",
            selector=f"caller-supplied {caller_chosen[0]}",
            evidence=(
                "an external function takes the token as a parameter, so the "
                "weird-token surface is attacker-chosen: "
                + ", ".join(caller_chosen[:4])
            ),
        ))
    else:
        fixed = [m.group(1) for m in _FIXED_ASSET_DECL.finditer(src)]
        if fixed:
            out.append(CustodiedAsset(
                kind="erc20", selector=fixed[0],
                evidence=f"fixed token held in state: {', '.join(fixed[:4])}",
            ))

    nm = _NATIVE_EVIDENCE.search(src)
    if nm:
        out.append(CustodiedAsset(
            kind="native", selector="msg.value",
            evidence=f"native ETH handling: {nm.group(0)}",
        ))
    return out


def extract_custody(
    sources: list[tuple[str, str]], *, type_texts: Iterable[str] = (),
) -> dict:
    """The structured custody block for ``value-flow.json``. Pure.

    ``sources`` is ``(repo-relative path, text)``. Ledgers are keyed by name
    across files, first declaration wins, so a contract and its interface do not
    produce two rows for one ledger.

    *type_texts* are sources read for **type definitions only** — the caller
    passes the files its scope filter removed. Every emitted fact still comes
    from ``sources`` alone. (#3767)
    """
    acc = _Acc()
    # A struct type is a definition, not a fact about this file: resolve the
    # value type of every struct-valued mapping against the whole corpus, since
    # the struct is normally declared in the interface the contract imports.
    # (#3766)
    #
    # The corpus for that lookup deliberately reaches PAST the engagement's
    # scope filter (`type_texts`), because the two halves of the idiom land on
    # opposite sides of it: an engagement scopes `contracts/core/StakeManager.sol`
    # and leaves `contracts/interfaces/IStakeManager.sol` out, so gathering
    # struct names from the in-scope set alone supplied nothing and the ERC-4337
    # EntryPoint's entire native-ETH ledger stayed invisible on a SCOPED run
    # while an unscoped run over the same tree saw it. A type name is not a
    # value-flow fact: it decides only whether an IN-SCOPE declaration is a
    # ledger, and no row, asset or credit site is ever read out of a
    # `type_texts` file, so this cannot let out-of-scope code clear or create an
    # in-scope fact the way #3192 guards against. (#3767)
    corpus_structs = value_struct_names_across(
        chain((t for _rel, t in sources), type_texts),
    )
    for rel, text in sources:
        for ledger in find_ledgers(text, rel, extra_structs=corpus_structs):
            acc.ledgers.setdefault(ledger.name, ledger)
        for asset in find_custodied_assets(text):
            if not any(
                a.kind == asset.kind and a.selector == asset.selector
                for a in acc.assets
            ):
                acc.assets.append(asset)

    ledgers = list(acc.ledgers.values())
    unwritten = [x.name for x in ledgers if x.classification == "unwritten"]
    value_ledgers = [x for x in ledgers if x.classification == "value-ledger"]
    counters = [x.name for x in ledgers if x.classification == "counter-or-config"]
    return {
        "ledgers": [x.to_dict() for x in ledgers],
        "custodiedAssets": [a.to_dict() for a in acc.assets],
        "summary": {
            # Type-selected candidates. NOT the same as confirmed accounting:
            # see valueLedgerCount.
            "ledgerCount": len(ledgers),
            # Credited AND debited, so value demonstrably moves through them.
            "valueLedgerCount": len(value_ledgers),
            "valueLedgers": [x.name for x in value_ledgers],
            # Assigned but never accumulated: a nonce, a counter, a config knob.
            "counterOrConfig": counters,
            "assetKinds": sorted({a.kind for a in acc.assets}),
            # A ledger nothing writes is a finding, not a reason to hide the row.
            "unwrittenLedgers": unwritten,
            "note": (
                "no value-holding state variable was found. This is 'nothing "
                "was located', not 'this contract holds no value'"
                if not ledgers else
                f"{len(ledgers)} candidate(s) located by type, of which "
                f"{len(value_ledgers)} are credited and debited and so hold "
                f"value; {len(counters)} are assigned but never accumulated "
                f"(counter or config) and {len(unwritten)} are never written"
            ),
        },
    }
