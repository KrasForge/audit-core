"""What may be called a validated finding (AUDIT-INV-01).

One predicate for the whole pipeline. An exploitable finding is admitted to
``p6/validated-findings.json`` on mechanical proof only:

* **EVM**: the PoC compiled and passed, the cheatcode and capital linter found
  nothing, and the counterfactual run (attack elided) failed on its assertion;
* **pack**: a verified ``<pack>-dynamic`` / ``<pack>-prove`` receipt.

Everything else needs a schema-checked non-exploit carve-out, or it stays
``unproven``. "I could not build the PoC" is unproven, never a carve-out.
"""

from __future__ import annotations

#: The only categories for which a runnable exploit is genuinely N/A.
CARVE_OUT_CATEGORIES: tuple[str, ...] = (
    "informational", "qa_gas", "trusted_admin_design",
)
#: `informational` and `qa_gas` assert there is no loss. A severity that says
#: otherwise contradicts the category, so the pair is refused.
_NO_LOSS = frozenset({"informational", "qa_gas"})
_LOSS_SEVERITIES = frozenset({"critical", "high", "medium"})
_MIN_TEXT = 20

#: Gate results 6B records per PoC run, all of which must be ``pass``.
GATES: tuple[str, ...] = ("lint", "counterfactual", "fork")


def carve_out_error(carve_out: object, *, severity: str = "") -> str:
    """``""`` when *carve_out* is a valid non-exploit record, else the defect.

    Shape: ``{"category", "reason", "demonstration"}``. The demonstration is
    required because a carve-out replaces the exploit, not the evidence.
    """
    if not isinstance(carve_out, dict):
        return "expected an object with category, reason and demonstration"
    category = carve_out.get("category")
    if category not in CARVE_OUT_CATEGORIES:
        return (f"category {category!r} is not one of "
                f"{', '.join(CARVE_OUT_CATEGORIES)}")
    for key in ("reason", "demonstration"):
        text = carve_out.get(key)
        if not isinstance(text, str) or len(text.strip()) < _MIN_TEXT:
            return f"{key} must be a string of at least {_MIN_TEXT} characters"
    unknown = sorted(set(carve_out) - {"category", "reason", "demonstration"})
    if unknown:
        return f"unknown field(s): {', '.join(unknown)}"
    if category in _NO_LOSS and severity.strip().lower() in _LOSS_SEVERITIES:
        return f"category '{category}' contradicts severity '{severity}'"
    return ""


def with_carve_out(finding: dict, carve_out: dict) -> dict:
    """*finding* recorded as admitted without an exploit, and why."""
    return {
        **finding, "status": "not-applicable", "nonExploit": dict(carve_out),
        "poc": {**(finding.get("poc") or {}), "verified": False,
                "notApplicableReason": carve_out["reason"]},
    }


def admission_error(finding: dict) -> str:
    """``""`` when *finding* may be in ``validated-findings.json``, else why not."""
    carve_out = finding.get("nonExploit")
    if carve_out:
        return carve_out_error(carve_out, severity=str(finding.get("severity") or ""))
    if finding.get("pack"):
        return "" if finding.get("receipt") else (
            "pack finding with no verified execution receipt")
    poc = finding.get("poc")
    if not isinstance(poc, dict) or poc.get("verified") is not True:
        return "no PoC was executed and passed"
    gates = poc.get("gates")
    gates = gates if isinstance(gates, dict) else {}
    failed = [g for g in GATES if gates.get(g) != "pass"]
    return f"PoC gate(s) not passed: {', '.join(failed)}" if failed else ""


def unproven_pack_row(row: object) -> bool:
    """Whether *row* is a pack hit with neither a receipt nor a carve-out.

    p7 and p8 also read p4 ``findings.json`` directly, for findings a human
    confirmed that p6 never built a PoC for. A bridged static hit sits in that
    file too, and must not be graded through it. (AUDIT-201)
    """
    return (isinstance(row, dict) and bool(row.get("pack"))
            and not row.get("receipt") and not row.get("nonExploit"))
