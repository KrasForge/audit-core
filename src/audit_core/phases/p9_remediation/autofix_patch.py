"""Phase 9.6 — mechanical remediations as runnable patches, not prose.

p9 verifies fixes and p8 recommends them, and every recommendation is text a
human retypes. For the mechanical subset (swap `tx.origin` for `msg.sender`,
check a low-level `send`, route a transfer through SafeERC20) the fix is a
structural rewrite that a machine can apply exactly. `autofix.py` (#2098)
implemented the applier and was imported by nothing, so the rules existed and no
patch was ever produced. (#3367)

What this does NOT do is apply anything. It emits a **unified diff** per file and
stops. Two reasons, and they are the whole design:

* A structural rewrite is only sound where the match is genuinely the bug. The
  rules are text patterns; `tx.origin` inside a comment, a `.transfer` on a
  payable address rather than a token, a `send` whose return is already checked
  one line down all match and must not be silently rewritten. The auditor is the
  one who can tell, so the patch goes to them.
* A fix the audit applied is a fix the audit cannot then verify independently.
  p9's job is to check that a fix resolves the finding; writing the fix and
  grading it in the same pass is not verification.

Rules are matched against the findings, not fired blindly: a rule contributes a
patch only where its tag appears in a reported finding for that file, so a clean
file is not rewritten because it happens to contain a matching string. A rule
that matched nothing is reported with that fact, because "we had a mechanical
fix for this class and the code did not have the shape" is a real answer.

Functional core / imperative shell: :func:`build_autofix_patch` is pure and
:func:`run_autofix_patch` does the I/O. Comby / ast-grep would do a precise
structural rewrite where installed; this ships the pure-Python applier so the
patch exists either way, and says which engine produced it.
"""

from __future__ import annotations

import difflib
import json
import re
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.autofix import STDLIB, apply_rule, declined_rewrites
from audit_core.models import AutofixPatch, FilePatch, UnmatchedRule
from audit_core.runner import log, which

PHASE = "9.6"

#: Rule id to the finding text that justifies applying it. A rule fires only
#: where a finding for that file says the class is actually present, so a
#: mechanical rewrite never lands on a file nobody reported.
RULE_TRIGGERS: dict[str, tuple[str, ...]] = {
    "tx-origin-to-msg-sender": ("tx.origin", "txorigin", "phishable"),
    "wrap-unchecked-send": ("unchecked send", "unchecked return", "return value",
                            "low-level call", "send("),
    "unsafe-to-safe-transfer": ("safeerc20", "safetransfer", "non-standard erc20",
                                "return value", "silent failure"),
    "unsafe-to-safe-transfer-from": ("safeerc20", "safetransfer", "transferfrom",
                                     "non-standard erc20", "return value",
                                     "silent failure"),
}

#: Rules whose rewrite calls a SafeERC20 member. Emitting one into a tree with no
#: SafeERC20 produces a patch that cannot compile: `safeTransfer` is not a member
#: of a bare `Erc20` interface. (#3543)
_NEEDS_SAFEERC20 = frozenset({
    "unsafe-to-safe-transfer", "unsafe-to-safe-transfer-from",
})

#: Evidence that SafeERC20 is reachable from this tree: an import of it, a
#: `using … for` directive, or the library's own declaration vendored in.
_SAFEERC20_RE = re.compile(
    r"\bimport\b[^;]*SafeERC20|using\s+SafeERC20\s+for|library\s+SafeERC20\b",
    re.IGNORECASE,
)


def safeerc20_available(sources: list[tuple[str, str]] | None) -> bool:
    """Whether a SafeERC20 rewrite could compile against *sources*. Pure. (#3543)

    The rewrite is the right shape and the dependency is the problem, so this
    decides whether the emitted patch is applicable rather than whether the
    rewrite is correct.
    """
    for _path, text in sources or []:
        if isinstance(text, str) and _SAFEERC20_RE.search(text):
            return True
    return False

#: The structural engines that would do this precisely. Absent, the pure-Python
#: applier still produces the patch; which one ran is recorded either way.
ENGINES = ("comby", "ast-grep")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _rows(payload: object, key: str) -> list[dict]:
    if not isinstance(payload, dict):
        return []
    return [r for r in (payload.get(key) or []) if isinstance(r, dict)]


#: Where a finding records its source locus, most specific first. `affectedCode`
#: is the ONLY location field a delivered p8 report finding has -- it is what the
#: report renders and what `report_prep` merges on -- and it was absent from this
#: chain, so `findings_by_file` returned {} for every well-formed report and the
#: tool skipped on its own documented default input, blaming the report. (#3460)
_LOCATION_KEYS: tuple[str, ...] = ("file", "location", "locus", "affectedCode")


def findings_by_file(report: dict | None) -> dict[str, list[str]]:
    """``{file: [finding text]}`` from a report or a findings artefact. Pure."""
    out: dict[str, list[str]] = {}
    for key in ("findings", "fixes"):
        for row in _rows(report, key):
            location = next(
                (str(row[k]) for k in _LOCATION_KEYS if str(row.get(k) or "").strip()),
                "",
            )
            name = Path(re.split(r"[:#]", location)[0]).name if location else ""
            if not name:
                continue
            blob = " ".join(
                str(row.get(k) or "")
                for k in ("title", "description", "rootCause", "recommendation",
                          "detector", "bugClass")
            ).lower()
            out.setdefault(name, []).append(blob)
    return out


def rules_for(file_name: str, findings: dict[str, list[str]]) -> list:
    """The rules a finding on *file_name* justifies. Pure."""
    blobs = findings.get(file_name) or []
    if not blobs:
        return []
    joined = " ".join(blobs)
    return [
        rule for rule in STDLIB
        if any(t in joined for t in RULE_TRIGGERS.get(rule.id, ()))
    ]


def _declined_reason(count: int) -> str:
    """Why a rule that MATCHED the source still emitted nothing. (#3907)"""
    return (
        f"the source has the shape at {count} site(s), but at each one the "
        f"applier bound a fragment rather than whole arguments, so the rewrite "
        f"was declined. A Solidity named-argument call, `f({{ to: to, amount: "
        f"amount }})`, is the usual cause: renaming the callee cannot rename "
        f"the argument labels, and `safeTransfer` declares that parameter "
        f"`value` where `transfer` declares it `amount`, so the emitted diff "
        f"would not compile. This is NOT a clean site. Apply the fix by hand"
    )


def build_autofix_patch(
    report: dict | None,
    sources: list[tuple[str, str]] | None = None,
    *,
    skip_tools: bool = False,
) -> AutofixPatch:
    """The whole ``autofix-patch.json`` payload. Pure."""
    findings = findings_by_file(report)
    if not findings:
        return AutofixPatch(
            status="skipped",
            skippedReason=(
                "no report or remediation artefact was supplied. Run "
                "report-write or remediation-check first; a rewrite is only "
                "applied where a finding says the class is present"
                if not report else
                "the report holds no findings at all, so there is nothing to "
                "patch. This is UNKNOWN about what needs fixing, not a clean "
                "target"
                if not (_rows(report, "findings") or _rows(report, "fixes")) else
                f"the report's findings carry no recognised location field "
                f"(looked for {', '.join(_LOCATION_KEYS)}), so there is nothing "
                f"to patch. This is UNKNOWN about what needs fixing, not a "
                f"clean target"
            ),
        )

    engine = "" if skip_tools else next((e for e in ENGINES if which(e)), "")
    patches: list[FilePatch] = []
    fired: set[str] = set()
    #: rule id -> how many matches the applier refused to rewrite. (#3907)
    declined: dict[str, int] = {}
    for path, text in (sources or []):
        if not isinstance(text, str):
            continue
        name = Path(path).name
        rules = rules_for(name, findings)
        if not rules:
            continue
        current = text
        applied: list[str] = []
        for rule in rules:
            refused = declined_rewrites(rule, current)
            if refused:
                declined[rule.id] = declined.get(rule.id, 0) + len(refused)
            current, made = apply_rule(rule, current)
            if made:
                applied.append(rule.id)
                fired.add(rule.id)
        if current == text:
            continue
        diff = "".join(difflib.unified_diff(
            text.splitlines(keepends=True), current.splitlines(keepends=True),
            fromfile=f"a/{path}", tofile=f"b/{path}",
        ))
        patches.append(FilePatch(
            file=path, rulesApplied=applied, diff=diff,
            hunks=diff.count("\n@@ "),
        ))

    unmatched = [
        UnmatchedRule(
            id=rule.id,
            description=rule.description,
            reason=(
                _declined_reason(declined[rule.id])
                if declined.get(rule.id) else
                "a finding justified this rule but the source did not have the "
                "shape it rewrites"
                if any(rule in rules_for(n, findings) for n in findings) else
                "no reported finding names this class, so the rule was not "
                "applied. That is the gate working, not a miss"
            ),
        )
        for rule in STDLIB if rule.id not in fired
    ]
    # A rewrite that calls a library the target cannot reach does not compile,
    # so say so on the artefact rather than shipping a patch that fails on
    # apply. The rewrite itself stays: it is the right shape, and naming the
    # missing piece is more useful to the auditor than declining. (#3543)
    needs_safe = sorted(fired & _NEEDS_SAFEERC20)
    gap = ""
    if needs_safe and not safeerc20_available(sources):
        gap = (
            f"{', '.join(needs_safe)} rewrites call SafeERC20 members, and no "
            f"import, `using … for` directive or vendored copy of SafeERC20 was "
            f"found in the supplied sources. Applied as emitted this patch does "
            f"NOT compile: safeTransfer/safeTransferFrom are not members of the "
            f"declared token type. Add the dependency (or a minimal in-repo "
            f"helper that checks the return value and asserts the token has "
            f"code) before applying"
        )

    return AutofixPatch(
        status="run",
        engine=engine or "pure-python",
        engineAvailable=bool(engine),
        patches=patches,
        filesPatched=len(patches),
        rulesFired=sorted(fired),
        unmatchedRules=unmatched,
        dependencyGap=gap,
        # Never compiled here: this function is pure and has no toolchain. The
        # field exists so an uncompiled patch is labelled a suggestion instead
        # of being presented as a fix. (#3543)
        compiled="not-attempted",
        skippedReason=(
            "" if engine else
            f"neither {' nor '.join(ENGINES)} is installed, so the patch comes "
            f"from the pure-Python applier. It is textual rather than "
            f"AST-precise; read the diff before applying"
        ),
        notes=(
            "these patches are NOT applied and NOT compiled, so each is a "
            "suggestion rather than a verified fix. A structural rewrite is "
            "only sound where the match is genuinely the bug, and a fix the "
            "audit applied is a fix the audit cannot then verify "
            "independently. Review each diff, apply it yourself, then re-run "
            "remediation-check"
            + (f". DEPENDENCY GAP: {gap}" if gap else "")
            + (
                f". DECLINED: {sum(declined.values())} structural match(es) "
                f"across {', '.join(sorted(declined))} were NOT rewritten "
                f"because the applier could not bind whole arguments at them. "
                f"Those sites still need the fix, by hand"
                if declined else ""
            )
        ),
    )


def run_autofix_patch(
    report: dict | None = None,
    sources: list[tuple[str, str]] | None = None,
    *,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> AutofixPatch:
    """Emit the mechanical patches and write the artefact. The shell."""
    _log("deriving mechanical remediation patches from the reported findings")
    result = build_autofix_patch(report, sources, skip_tools=skip_tools)
    if result.status == "skipped":
        _log(f"skipped: {result.skippedReason}")
    else:
        _log(
            f"{result.filesPatched} file(s) patched by "
            f"{len(result.rulesFired)} rule(s) via {result.engine}"
        )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "autofix-patch.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result
