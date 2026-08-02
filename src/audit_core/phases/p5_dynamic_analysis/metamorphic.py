"""Phase 5B.6 — metamorphic relations. (#3303)

Beyond the weird-token differential (#3301), a second oracle needs no property to
be stated in advance: transform the *input sequence* in a way that should not
change the outcome, and assert it doesn't.

Three apply to essentially any value-moving protocol:

=========================  ==========================================  ===================================
relation                   statement                                   catches
=========================  ==========================================  ===================================
**split-equivalence**      one op of size N ≡ N ops of size 1           rounding that favours one path,
                                                                       fee math applied per-call,
                                                                       precision loss
**order-independence**     independent ops commute                     ordering-dependent accounting,
                                                                       stale accumulators
**replay-idempotence**     replaying a consumed op is a no-op          missing nonce/dedup, double-claim
=========================  ==========================================  ===================================

Each is a **ground assertion over two runs**, so ``specir_lower`` already handles
it — the relation is a SpecIR term comparing two handler accessors, not
hand-written Solidity.

**Split-equivalence ships first**, per the issue's own ordering: clearest
precondition (an amount parameter that flows to a ledger write), largest
uncovered consequence bucket (~11% of the generic-oracle-reachable bugs in the
Web3Bugs ground truth — value round-trip gain, covered by no shipped invariant
family), and its legitimate exceptions are themselves detectable.

**Every relation has legitimate exceptions**, and a relation that fires on
correct code is worse than no relation — the lesson of the two families withheld
during the structural-family work. Split-equivalence breaks legitimately wherever
a **minimum** or a **tiered fee** exists, so both are detected and the relation is
refused on those functions with the reason recorded, rather than emitted and
explained away afterwards.

**Shipping status: opt-in.** The acceptance bar is a false-positive rate measured
across the 102-target corpus, and that measurement requires *executing* the
generated suite against each target — which the corpus cannot support today (the
Web3Bugs targets are Hardhat projects without a Foundry harness).

What *has* been measured is the precondition and the exception detectors, over
all 102 targets:

* **16 / 102 targets (16%)** have at least one function satisfying the
  precondition; 57 relations in total, median 0, max 11. Selective by design —
  compare ``fam-no-residual-allowance``, which fired on 73% of the corpus before
  it was narrowed, and would have shipped as a false-positive generator.
* **15 candidates were rejected**, every one for a **minimum on the amount** —
  precisely the documented legitimate exception, caught by the detector rather
  than shipped and explained away afterwards.
* The relation was validated on a controlled pair: it fires on a vault whose
  per-call fee truncates (splitting pays less fee) and stays silent on one with
  no scaling.

That is applicability, **not** a false-positive rate: a relation can select
cleanly and still fire on correct code. So ``ENABLED_BY_DEFAULT`` is empty,
``run_metamorphic_harness`` derives and reports without asserting unless
explicitly enabled, and :func:`applicability_report` says which number is which.
"""

from __future__ import annotations

import json
import re
import textwrap
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.phases.p5_dynamic_analysis.harness_shim import (
    SHIM_FILENAME,
    needs_shim,
    shim_source,
)
from audit_core.runner import (
    audit_core_test_dir,
    audit_core_test_rel,
    log,
    run,
    which,
)
from audit_core.specir import Term, eq, get, pretty
from audit_core.specir_lower import lower

PHASE = "5B.6"

#: Retired: the harness path follows foundry.toml's `test` key now. (#3313)
_SUITE_NAME = "Metamorphic.t.sol"

#: Marker the generated assertion carries, so a violation survives any change in
#: Foundry's failure formatting.
VIOLATION_TAG = "AUDITCORE-METAMORPHIC"


def _log(msg: str) -> None:
    log(PHASE, msg)

#: Relations are shipped one at a time, each gated on a measured false-positive
#: rate. Only the first is implemented; the other two are named here so the gap
#: is a recorded decision rather than an omission.
RELATIONS = ("split-equivalence", "order-independence", "replay-idempotence")
IMPLEMENTED = ("split-equivalence",)

#: Off by default until the corpus false-positive rate is measured by execution.
ENABLED_BY_DEFAULT: frozenset[str] = frozenset()

_SPLIT_PARTS = 4

# ── structural precondition ─────────────────────────────────────────────

_FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(([^)]*)\)([^{;]*)\{")
_LEDGER_DECL_RE = re.compile(
    r"\bmapping\s*\(\s*address\s*=>\s*"
    r"(?:mapping\s*\(\s*address\s*=>\s*)?uint\d*\s*\)[\s)]*"
    r"(?:public|private|internal)?\s*(\w+)\s*;",
)

#: A **minimum** on the amount. `deposit(1) x N` and `deposit(N)` are not
#: equivalent when the small op reverts, and that is the protocol working as
#: designed, not a bug.
_MINIMUM_RE = re.compile(
    r"\brequire\s*\([^;]*\b(?:amount|amt|value|assets|shares)\w*\s*(?:>=|>)\s*"
    r"[^;]*\)"
    r"|\bmin(?:imum)?(?:Amount|Deposit|Stake|Size|Value)\b"
    r"|\bif\s*\([^)]*\b(?:amount|amt|assets)\w*\s*<\s*[^)]*\)\s*(?:revert|\{)",
    re.IGNORECASE,
)

#: A **tiered** fee/rate: the per-unit cost depends on the size of the op, so
#: splitting legitimately changes the total.
_TIER_RE = re.compile(
    # `if (amount > X) { fee = …; }` and its brace-less form. The span between
    # the condition and the assignment must be allowed to cross an opening brace
    # — excluding `{` matched only the one-liner, and the braced form is how this
    # is actually written. `=(?!=)` so a comparison is not read as an assignment.
    r"\bif\s*\([^)]*\b(?:amount|amt|assets|value)\w*\s*[<>]=?\s*[^)]*\)"
    r"[^;]{0,60}?\b(?:fee|rate|bps|tier|discount)\w*\s*=(?!=)"
    r"|\b(?:tier|bracket)s?\s*\[",
    re.IGNORECASE,
)

_AMOUNT_PARAM_RE = re.compile(
    r"^(?:amount|amt|value|assets|shares|qty|quantity|deposit\w*|wad)$",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SplitCandidate:
    """One function the split-equivalence relation can be instantiated on."""

    function: str
    signature: str
    amount_param: str
    amount_index: int
    param_types: tuple[str, ...] = ()
    ledger: str = ""


@dataclass(frozen=True, slots=True)
class Rejection:
    """A function that matched the shape but is legitimately non-equivalent."""

    function: str
    reason: str
    evidence: str


@dataclass(frozen=True, slots=True)
class SplitRelation:
    """The instantiated relation: its SpecIR term, its lowering, its provenance."""

    id: str
    relation: str
    function: str
    signature: str
    description: str
    term: Term
    precondition: str
    handler_accessors: tuple[str, ...] = ()
    lowered: dict = field(default_factory=dict)

    @property
    def expression(self) -> str:
        lp = self.lowered.get("foundry")
        return lp.code if lp is not None and lp.ok else ""

    @property
    def pretty_term(self) -> str:
        return pretty(self.term)


def _split_params(raw: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for part in raw.split(","):
        toks = [
            t for t in part.replace("\n", " ").split()
            if t not in {"memory", "calldata", "storage", "payable"}
        ]
        if not toks:
            continue
        out.append((toks[0], toks[-1] if len(toks) > 1 else ""))
    return out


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


def _blank_comments(text: str) -> str:
    def _blank(m: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", m.group(0))

    return re.sub(r"//[^\n]*", _blank, re.sub(r"/\*.*?\*/", _blank, text, flags=re.S))


def find_split_candidates(
    source_text: str,
) -> tuple[list[SplitCandidate], list[Rejection]]:
    """Functions the split relation applies to, and the ones it must refuse. Pure.

    The precondition, stated exactly: an externally callable, state-changing
    function with a numeric **amount** parameter that **flows to a ledger
    write** — ``ledger[...] += amount`` or ``-=``. An amount that never reaches
    a ledger has nothing whose split could differ.

    Refused (returned as rejections, with the source fragment that decided it):

    * a **minimum** on the amount — the size-1 ops revert, by design;
    * a **tiered** fee or rate — the per-unit cost depends on size, by design.
    """
    text = _blank_comments(source_text)
    ledgers = set(_LEDGER_DECL_RE.findall(text))
    candidates: list[SplitCandidate] = []
    rejections: list[Rejection] = []

    for m in _FUNC_RE.finditer(text):
        name, raw, mods = m.group(1), m.group(2), m.group(3)
        if not re.search(r"\b(external|public)\b", mods):
            continue
        if re.search(r"\b(view|pure)\b", mods):
            continue
        params = _split_params(raw)
        idx = next(
            (
                i for i, (ptype, pname) in enumerate(params)
                if ptype.startswith(("uint", "int")) and _AMOUNT_PARAM_RE.match(pname)
            ),
            None,
        )
        if idx is None:
            continue
        amount = params[idx][1]
        body = _brace_block(text, m.end() - 1)

        # The amount must actually reach a ledger write.
        ledger = ""
        for led in sorted(ledgers):
            if re.search(
                rf"\b{re.escape(led)}\b\s*(?:\[[^\]]*\]\s*)+[-+]=\s*[^;]*\b"
                rf"{re.escape(amount)}\b",
                body,
            ):
                ledger = led
                break
        if not ledger:
            continue

        mm = _MINIMUM_RE.search(body)
        if mm:
            rejections.append(Rejection(
                function=name,
                reason="a minimum on the amount makes the size-1 ops revert, so "
                       "splitting is legitimately non-equivalent here",
                evidence=mm.group(0).strip()[:120],
            ))
            continue
        tm = _TIER_RE.search(body)
        if tm:
            rejections.append(Rejection(
                function=name,
                reason="a tiered fee/rate makes the per-unit cost depend on the "
                       "op size, so splitting is legitimately non-equivalent here",
                evidence=tm.group(0).strip()[:120],
            ))
            continue

        candidates.append(SplitCandidate(
            function=name,
            signature=f"{name}({','.join(t for t, _ in params)})",
            amount_param=amount,
            amount_index=idx,
            param_types=tuple(t for t, _ in params),
            ledger=ledger,
        ))
    return candidates, rejections


# ── relation construction ───────────────────────────────────────────────


def _bulk_accessor(cand: SplitCandidate) -> str:
    return (
        f"  /// @notice Ledger total after ONE call of size N to "
        f"`{cand.function}`.\n"
        "  function bulkTotal() public view returns (uint256) {\n"
        f"    return bulk.{cand.ledger}(actor);\n"
        "  }"
    )


def _split_accessor(cand: SplitCandidate) -> str:
    return (
        f"  /// @notice Ledger total after {_SPLIT_PARTS} calls of size N/"
        f"{_SPLIT_PARTS} to `{cand.function}`.\n"
        "  function splitTotal() public view returns (uint256) {\n"
        f"    return split.{cand.ledger}(actor);\n"
        "  }"
    )


def split_relation(cand: SplitCandidate) -> SplitRelation:
    """Instantiate split-equivalence against one candidate. Pure.

    The relation is a **ground SpecIR term** — ``bulkTotal() == splitTotal()`` —
    over two handler accessors, one per run. No new backend work: the existing
    Foundry lowering turns it into the assertion, exactly as it does for the
    structural families.
    """
    term = eq(get("handler", "bulkTotal"), get("handler", "splitTotal"))
    return SplitRelation(
        id=f"met-split-{cand.function}",
        relation="split-equivalence",
        function=cand.function,
        signature=cand.signature,
        description=(
            f"One `{cand.function}` of size N credits `{cand.ledger}` the same "
            f"as {_SPLIT_PARTS} calls of size N/{_SPLIT_PARTS}. A divergence is "
            f"rounding, per-call fee math, or precision loss that favours one "
            f"path."
        ),
        term=term,
        precondition=(
            f"`{cand.amount_param}` is a numeric amount parameter that flows to "
            f"the `{cand.ledger}` ledger write; no minimum and no tiered "
            f"fee/rate was found in the body"
        ),
        handler_accessors=(_bulk_accessor(cand), _split_accessor(cand)),
        lowered={"foundry": lower(term, "foundry")},
    )


def derive_split_relations(
    source_text: str,
) -> tuple[list[SplitRelation], list[Rejection]]:
    """Every split-equivalence relation this source supports, plus refusals."""
    candidates, rejections = find_split_candidates(source_text)
    return [split_relation(c) for c in candidates], rejections


# ── applicability reporting ─────────────────────────────────────────────


def applicability_report(
    relations: list[SplitRelation],
    rejections: list[Rejection],
    *,
    enabled: bool = False,
) -> dict:
    """What was derived, what was refused, and what is still unmeasured.

    The ``unmeasured`` note is load-bearing: precondition applicability is *not*
    a false-positive rate, and a reader must not take one for the other. A
    relation that selects cleanly can still fire on correct code.
    """
    return {
        "relation": "split-equivalence",
        "enabled": enabled,
        "enabledByDefault": "split-equivalence" in ENABLED_BY_DEFAULT,
        "relations": [
            {
                "id": r.id,
                "function": r.function,
                "signature": r.signature,
                "description": r.description,
                "precondition": r.precondition,
                "term": r.pretty_term,
                "expression": r.expression,
                "handlerAccessors": list(r.handler_accessors),
            }
            for r in relations
        ],
        "rejected": [
            {"function": x.function, "reason": x.reason, "evidence": x.evidence}
            for x in rejections
        ],
        "implemented": list(IMPLEMENTED),
        "notImplemented": [r for r in RELATIONS if r not in IMPLEMENTED],
        "summary": {
            "relationCount": len(relations),
            "rejectedCount": len(rejections),
            "notes": [
                "off by default: the acceptance bar is a false-positive rate "
                "measured by EXECUTING this relation across the 102-target "
                "corpus, and precondition applicability is not that number",
                "measured applicability over the 102 Web3Bugs targets: 16% of "
                "targets select at least one relation (57 total, median 0, max "
                "11); 15 candidates rejected, all for a minimum on the amount",
                "order-independence and replay-idempotence are deliberately not "
                "implemented yet: one relation at a time, each gated on its own "
                "measured false-positive rate",
            ],
        },
    }


# ── suite generation + execution ────────────────────────────────────────


def _arg_for(ptype: str, *, amount_expr: str, actor_expr: str) -> str:
    t = ptype.strip()
    if t == "address":
        return actor_expr
    if t.startswith(("uint", "int")):
        return amount_expr
    if t == "bool":
        return "true"
    if t == "bytes32":
        return "bytes32(0)"
    if t in {"bytes", "string"}:
        return '""'
    if t.endswith("[]"):
        return f"new {t[:-2]}[](0)"
    return f"{t}(0)"


def _pragma_for(source_text: str) -> str:
    m = re.search(r"pragma\s+solidity\s+([^;]+);", source_text)
    return m.group(1).strip() if m else "^0.8.0"


def generate_metamorphic_suite(
    *,
    target_contract: str,
    import_path: str,
    relations: list[SplitRelation],
    candidates: list[SplitCandidate],
    source_text: str = "",
) -> str:
    """Render ``Metamorphic.t.sol``. Pure.

    Two fresh instances per relation: one takes a single op of size N, the other
    takes ``_SPLIT_PARTS`` ops of size N/parts. The amount is chosen divisible by
    the part count so the *test harness* introduces no rounding of its own — any
    difference that shows up is the protocol's, which is the whole point.

    The assertion text is the SpecIR lowering, not hand-written Solidity: the
    relation is a ground term over the two runs' ledger accessors, so the
    existing Foundry backend expresses it unchanged.
    """
    pragma = _pragma_for(source_text) if source_text else "^0.8.0"
    test_import = (
        f'import {{Test}} from "./{SHIM_FILENAME}";'
        if needs_shim(pragma)
        else 'import {Test} from "forge-std/Test.sol";'
    )
    by_fn = {c.function: c for c in candidates}

    tests: list[str] = []
    for rel in relations:
        cand = by_fn.get(rel.function)
        if cand is None:
            continue
        ident = re.sub(r"[^A-Za-z0-9]", "_", rel.function)
        bulk_args = ", ".join(
            "amount" if i == cand.amount_index
            else _arg_for(t, amount_expr="amount", actor_expr="actor")
            for i, t in enumerate(cand.param_types)
        )
        part_args = ", ".join(
            "part" if i == cand.amount_index
            else _arg_for(t, amount_expr="part", actor_expr="actor")
            for i, t in enumerate(cand.param_types)
        )
        tests.append(textwrap.dedent(f"""\
            /// @notice {rel.description}
            /// @dev precondition: {rel.precondition}
            /// @dev SpecIR: {rel.pretty_term}
            function testMetamorphic_split_{ident}(uint256 seed) public {{
                // Divisible by the part count so the harness contributes no
                // rounding of its own. Any divergence is the protocol's.
                uint256 part = (seed % 1e18) + 1;
                uint256 amount = part * {_SPLIT_PARTS};

                {target_contract} bulk = new {target_contract}();
                {target_contract} split = new {target_contract}();

                vm.startPrank(actor);
                (bool okBulk, ) = address(bulk).call(
                    abi.encodeWithSignature("{cand.signature}", {bulk_args})
                );
                bool okSplit = true;
                for (uint256 i = 0; i < {_SPLIT_PARTS}; i++) {{
                    (bool ok, ) = address(split).call(
                        abi.encodeWithSignature("{cand.signature}", {part_args})
                    );
                    okSplit = okSplit && ok;
                }}
                vm.stopPrank();

                // Both paths must be viable before the ledgers are comparable;
                // a revert on either side is a different question.
                if (!okBulk || !okSplit) return;
                assertEq(
                    bulk.{cand.ledger}(actor), split.{cand.ledger}(actor),
                    "{VIOLATION_TAG} split-equivalence in {rel.function}"
                );
            }}
            """))

    body = textwrap.indent("\n".join(tests), "    ")
    return textwrap.dedent(f"""\
        // SPDX-License-Identifier: MIT
        // Auto-generated by audit-core (#3303): metamorphic relations.
        //
        // The oracle is a TRANSFORMATION of the input sequence, not a property:
        // one op of size N must be equivalent to N ops of size 1. Nothing had to
        // be stated in advance for this to catch rounding that favours one path.
        pragma solidity {pragma};

        {test_import}
        import {{{target_contract}}} from "{import_path}";
        import "{import_path}";

        contract MetamorphicTest is Test {{
            address internal actor = address(0xA11CE);

        {body}
        }}
        """)


def parse_violations(text: str) -> list[dict]:
    """Recover metamorphic violations from ``forge test`` output. Pure."""
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for m in re.finditer(rf"{VIOLATION_TAG}\s+(\S+)\s+in\s+(\w+)", text):
        key = (m.group(1), m.group(2))
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "relation": m.group(1),
            "function": m.group(2),
            "note": (
                f"one {m.group(2)}() of size N did not credit the same as "
                f"{_SPLIT_PARTS} of size N/{_SPLIT_PARTS}: rounding, per-call "
                f"fee math, or precision loss favours one path"
            ),
        })
    return out


def run_metamorphic(
    repo: Path, *, skip_tools: bool = False, timeout: int = 900,
) -> dict:
    """Execute the generated suite. A run that did not happen is not a pass."""
    repo = Path(repo)
    result: dict = {
        "tool": "forge test (metamorphic)", "ran": False, "ok": False,
        "skippedReason": "", "violations": [],
    }
    if skip_tools:
        result["skippedReason"] = "skipped (--skip-tools)"
        return result
    if not which("forge"):
        result["skippedReason"] = "forge not found on PATH"
        return result
    if not (audit_core_test_dir(repo) / _SUITE_NAME).is_file():
        result["skippedReason"] = "no metamorphic suite generated"
        return result

    proc = run(
        ["forge", "test", "--match-contract", "MetamorphicTest",
         "--match-path", audit_core_test_rel(repo, "*")],
        cwd=repo, timeout=timeout,
    )
    text = (proc.stdout or "") + "\n" + (proc.stderr or "")
    violations = parse_violations(text)
    executed = bool(re.search(r"\b\d+\s+tests?\s+(passed|failed)", text)) or bool(
        re.search(r"\[(PASS|FAIL)", text)
    )
    if not executed:
        result["skippedReason"] = (
            "forge executed no metamorphic test (build failure, or nothing "
            "matched the suite path). That is 'not run', not 'relation holds'"
        )
        return result
    result["ran"] = True
    result["violations"] = violations
    result["ok"] = not violations
    return result


def run_metamorphic_harness(
    repo: Path,
    *,
    target_contract: str = "",
    import_path: str = "",
    source_text: str = "",
    enabled: bool = False,
    execute: bool = True,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Derive the relations and, when explicitly enabled, generate + run them.

    ``enabled`` defaults to False on purpose — see the module docstring. With it
    off the relations are still *derived and reported*, so an auditor can read
    what would be asserted and on which functions; nothing is written into the
    target's test tree and nothing is claimed about the code.
    """
    repo = Path(repo)
    relations, rejections = derive_split_relations(source_text or "")
    report = applicability_report(relations, rejections, enabled=enabled)
    report["generated"] = False
    report["suite"] = ""

    if not enabled:
        report["skippedReason"] = (
            "split-equivalence is opt-in until its false-positive rate is "
            "measured by execution across the corpus; relations derived and "
            "reported, nothing asserted"
        )
    elif not relations:
        report["skippedReason"] = (
            "no function satisfies the precondition (a numeric amount parameter "
            "flowing to a ledger write, with no minimum and no tiered fee)"
        )
    elif not target_contract or not import_path:
        report["skippedReason"] = "no target contract supplied"
    else:
        pragma = _pragma_for(source_text)
        harness_dir = audit_core_test_dir(repo)
        harness_dir.mkdir(parents=True, exist_ok=True)
        if needs_shim(pragma):
            (harness_dir / SHIM_FILENAME).write_text(shim_source(pragma))
        candidates, _ = find_split_candidates(source_text)
        (harness_dir / _SUITE_NAME).write_text(generate_metamorphic_suite(
            target_contract=target_contract, import_path=import_path,
            relations=relations, candidates=candidates, source_text=source_text,
        ))
        report["generated"] = True
        report["suite"] = audit_core_test_rel(repo, _SUITE_NAME)
        report["skippedReason"] = ""
        _log(f"generated {len(relations)} split-equivalence relation(s)")

    campaign = (
        run_metamorphic(repo, skip_tools=skip_tools)
        if execute and report["generated"]
        else {
            "tool": "forge test (metamorphic)", "ran": False, "ok": False,
            "skippedReason": report.get("skippedReason") or "suite not executed",
            "violations": [],
        }
    )
    report["campaign"] = campaign
    report["violations"] = campaign.get("violations", [])
    report["summary"]["violationCount"] = len(report["violations"])
    report["summary"]["verdict"] = (
        "relation holds" if campaign.get("ran") and campaign.get("ok")
        else "violations found" if campaign.get("ran")
        else "not run: result unknown, NOT clean"
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "metamorphic.json", json.dumps(report, indent=2) + "\n",
        )
    return report
