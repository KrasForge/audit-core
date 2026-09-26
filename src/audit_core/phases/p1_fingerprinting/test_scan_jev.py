"""Typed-model (Jev) test categories and untested paths from test bodies: row 1.16. (#3878)

Categories used to be matched on test NAMES only (#3169), so a test called
``test_scenario3`` that re-enters a vault claimed nothing, and a contract with
no test *named* for it read as untested. With the model available, one request
per Solidity test file asks, per test function, a Noul per category over the
body and the target functions it calls, and, per contract still reported
untested, whether the file exercises it.

Both directions are claims about ABSENCE, which is the expensive thing to get
wrong, so the model only ever ADDS evidence of testing: a category past
``TEST_CATEGORY_TAU`` joins ``categoriesTested`` and a contract past it leaves
``untestedPaths``, each with its decision id. A low-confidence answer never
removes a path. Called only when the model is available, so a keyless
``testScan`` is unchanged.
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.jev import JevSession, Noul
from audit_core.models import SuiteScan
from audit_core.phases.p1_fingerprinting import jev_p1

CATEGORY_TEXT = {
    "reentrancy": "re-entering the target from a callback or external call",
    "replay": "replaying a signature, message or nonce",
    "rounding": "rounding, precision loss or dust amounts",
    "upgrade": "an upgrade, re-initialisation or storage layout change",
    "access-control": "a caller without the required role or ownership",
    "overflow": "arithmetic overflow or underflow at the bounds",
    "flash-loan": "a flash loan or single-transaction price manipulation",
    "frontrun": "front-running, sandwiching or transaction ordering",
}
_CALL_RE = re.compile(r"\.(\w+)\s*\(")
_MAX_TESTS = 40


def _category_q(cat: str) -> Noul:
    return Noul(f"Does this test exercise {CATEGORY_TEXT.get(cat, cat)}? Judge from what "
                f"the test body does, not from its name.")


def _exercises_q(contract: str) -> Noul:
    return Noul(f"Does this test file exercise the contract `{contract}`: deploy it, or "
                f"call its functions and check the result?")


def apply_jev(js: JevSession, repo: Path, sol_paths: list[str], categories: list[str],
              scope_contracts: list[str], zero_cov: list[str], ts: SuiteScan) -> SuiteScan:
    """Row 1.16 over a finished name-matched ``SuiteScan``. Imperative shell."""
    from audit_core.jev_state import functions
    from audit_core.phases.p1_fingerprinting.test_scan import _match_categories

    heuristic_untested = list(ts.untestedPaths)
    # Only the heuristic fallback reasons from the tests; forge coverage data
    # is a measurement and is not second-guessed.
    askable_untested = [] if zero_cov else heuristic_untested
    items = []
    for rel in sorted(sol_paths):
        try:
            text = (repo / rel).read_text(errors="replace")
        except OSError:
            continue
        tests: dict[str, str] = {}
        calls: dict[str, list[str]] = {}
        for fn in functions(text):
            if not re.match(r"(?:test|invariant)", fn["name"]):
                continue
            body = text[fn["start"]:fn["end"]]
            tests[fn["name"]] = body
            calls[fn["name"]] = sorted(set(_CALL_RE.findall(body)))[:30]
            if len(tests) >= _MAX_TESTS:
                break
        qs: dict = {}
        for name in tests:
            for cat in categories:
                qs[f"{name}::{cat}"] = _category_q(cat)
        for c in askable_untested:
            stem = Path(c).stem
            if re.search(rf"\b{re.escape(stem)}\b", text):
                qs[f"exercises::{c}"] = _exercises_q(stem)
        if qs:
            items.append((rel, {"file": rel, "tests": tests, "calledFunctions": calls}, qs))
    results = js.ask_many([(st, qs) for _r, st, qs in items], consumers=[
        jev_p1.consumer("fingerprint.json", f"testScan[{rel}]") for rel, *_ in items])
    added: dict[str, dict] = {}
    removed: dict[str, dict] = {}
    per_test: dict[str, dict] = {}
    for (rel, st, _qs), res in zip(items, results, strict=True):
        answers = res.answers or {}
        for name in st["tests"]:
            got = []
            for cat in categories:
                a = answers.get(f"{name}::{cat}")
                if a is not None and float(a.value) >= jev_p1.TEST_CATEGORY_TAU:
                    got.append(cat)
                    row = added.setdefault(cat, {"jevDecisionIds": [], "tests": []})
                    row["jevDecisionIds"].append(a.decisionId)
                    row["tests"].append(f"{rel}::{name}")
            if any(f"{name}::{c}" in answers for c in categories):
                per_test[f"{rel}::{name}"] = {"value": got,
                                              "heuristicValue": _match_categories([name])}
        for key, a in answers.items():
            if key.startswith("exercises::") and float(a.value) >= jev_p1.TEST_CATEGORY_TAU:
                c = key.split("::", 1)[1]
                removed.setdefault(c, jev_p1.stamp(a, value="tested", testFile=rel,
                                                   heuristicValue="untested"))
    if per_test:
        ts.jev["tests"] = per_test
    new_cats = sorted(set(ts.categoriesTested) | set(added))
    if added:
        ts.jev["categoriesTested"] = {
            "value": new_cats, "heuristicValue": list(ts.categoriesTested),
            "added": {c: r for c, r in added.items() if c not in ts.categoriesTested}}
        ts.categoriesTested = new_cats
    if removed:
        ts.untestedPaths = [p for p in ts.untestedPaths if p not in removed]
        ts.jev["untestedPaths"] = {"value": list(ts.untestedPaths),
                                   "heuristicValue": heuristic_untested, "removed": removed}
    return ts
