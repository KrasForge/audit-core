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
from audit_core.autofix import STDLIB, apply_rule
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


#: One place a rule would rewrite: ``(path, rule id, 1-based line, matched text)``.
SiteKey = tuple[str, str, int]


def candidate_sites(
    report: dict | None, sources: list[tuple[str, str]] | None,
) -> list[tuple[str, str, int, str]]:
    """Every site a justified rule would rewrite, in application order. Pure.

    Rules apply in sequence and each rewrite stays on its line, so a site's
    line is stable across the sequence; a later rule sees the earlier rules'
    output, exactly as :func:`build_autofix_patch` applies them. (#3816)
    """
    findings = findings_by_file(report)
    out: list[tuple[str, str, int, str]] = []
    for path, text in sources or []:
        if not isinstance(text, str):
            continue
        current = text
        for rule in rules_for(Path(path).name, findings):
            for m in rule._compiled().finditer(current):
                out.append((path, rule.id, current.count("\n", 0, m.start()) + 1, m.group(0)))
            current, _ = apply_rule(rule, current)
    return out


def _apply_rule_except(rule, source: str, skip_lines: set[int]):
    """:func:`audit_core.autofix.apply_rule`, leaving the matches on *skip_lines*."""
    pat = rule._compiled()
    made = []
    out: list[str] = []
    pos = 0
    for m in pat.finditer(source):
        line = source.count("\n", 0, m.start()) + 1
        if line in skip_lines:
            continue
        out.append(source[pos:m.start()])
        out.append(rule._expand(m))
        pos = m.end()
        made.append(line)
    out.append(source[pos:])
    return "".join(out), made


def _site_rejected(record: dict | None) -> bool:
    from audit_core.phases.p9_remediation.jev_p9 import recorded_noul

    return record is not None and recorded_noul(record) == "no"


def build_autofix_patch(
    report: dict | None,
    sources: list[tuple[str, str]] | None = None,
    *,
    skip_tools: bool = False,
    site_verdicts: dict[SiteKey, dict] | None = None,
) -> AutofixPatch:
    """The whole ``autofix-patch.json`` payload. Pure.

    *site_verdicts* (``{(path, rule id, line): record}``, the typed model's
    "is this match the bug?" answers, #3816) leaves a site the model answered
    "no" unrewritten. ``None`` is today's path exactly.
    """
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
    rejected_all: set[str] = set()
    all_sites: list[dict] = []
    for path, text in (sources or []):
        if not isinstance(text, str):
            continue
        name = Path(path).name
        rules = rules_for(name, findings)
        if not rules:
            continue
        current = text
        applied: list[str] = []
        file_sites: list[dict] = []
        for rule in rules:
            if site_verdicts is None:
                current, made = apply_rule(rule, current)
            else:
                lines = {ln for (p, rid, ln) in site_verdicts
                         if p == path and rid == rule.id}
                skip = {ln for ln in lines
                        if _site_rejected(site_verdicts.get((path, rule.id, ln)))}
                for ln in sorted(lines):
                    rec = site_verdicts[(path, rule.id, ln)]
                    file_sites.append({"rule": rule.id, "line": ln,
                                       "rewritten": ln not in skip, **rec})
                current, made = _apply_rule_except(rule, current, skip)
                if lines and not made:
                    rejected_all.add(rule.id)
            if made:
                applied.append(rule.id)
                fired.add(rule.id)
        if file_sites:
            all_sites.extend({"file": path, **s} for s in file_sites)
        if current == text:
            continue
        diff = "".join(difflib.unified_diff(
            text.splitlines(keepends=True), current.splitlines(keepends=True),
            fromfile=f"a/{path}", tofile=f"b/{path}",
        ))
        patches.append(FilePatch(
            file=path, rulesApplied=applied, diff=diff,
            hunks=diff.count("\n@@ "),
            jev={"sites": file_sites} if file_sites else {},
        ))

    unmatched = [
        UnmatchedRule(
            id=rule.id,
            description=rule.description,
            reason=(
                "a finding justified this rule and the source had the shape, but "
                "the typed model judged no match to be the bug (a comment, or a "
                "call already checked), so no site was rewritten"
                if rule.id in rejected_all else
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
        ),
        jev={"sites": all_sites} if all_sites else {},
    )


# ── typed-decision model: is this match the bug (#3816) ────────────────────
#
# A rule fires on a substring, and the docstring above admits the match lands
# in comments and on sends already checked one line down. With the model on,
# every site a justified rule would rewrite is asked one Noul over the site's
# neighbourhood and enclosing function, the findings on that file and the
# rule's description. A "no" leaves the site unrewritten; a "yes" or an unsure
# answer rewrites it exactly as before. The rewrite text is the rule's, never
# the model's.

_SITE_RADIUS = 10


def _finding_rows_by_file(report: dict | None) -> dict[str, list[dict]]:
    from audit_core.phases.p9_remediation.jev_p9 import finding_record

    out: dict[str, list[dict]] = {}
    for key in ("findings", "fixes"):
        for row in _rows(report, key):
            location = next(
                (str(row[k]) for k in _LOCATION_KEYS if str(row.get(k) or "").strip()), "")
            name = Path(re.split(r"[:#]", location)[0]).name if location else ""
            if name:
                out.setdefault(name, []).append(finding_record(row))
    return out


def _site_state(text: str, line: int, path: str, findings: list[dict], rule) -> dict:
    from audit_core.source_bodies import function_at_line

    lines = text.split("\n")
    lo, hi = max(1, line - _SITE_RADIUS), min(len(lines), line + _SITE_RADIUS)
    state: dict = {
        "file": path, "line": line,
        "snippet": "\n".join(f"{i}: {lines[i - 1]}" for i in range(lo, hi + 1)),
        "rule": {"id": rule.id, "description": rule.description,
                 "match": rule.match, "rewrite": rule.rewrite},
        "findings": findings[:8],
    }
    loc = function_at_line(text, line)
    if loc is not None:
        state["function"] = text[loc[1]:loc[3] + 1]
    return state


def ask_site_verdicts(
    report: dict | None,
    sources: list[tuple[str, str]] | None,
    *,
    output_dir: Path | None = None,
) -> dict[SiteKey, dict] | None:
    """The model's answer per rewrite site, or ``None`` with the model off."""
    from audit_core import jev
    from audit_core.jev import Noul
    from audit_core.phases.p9_remediation import jev_p9

    if not jev.enabled():
        return None
    rules = {r.id: r for r in STDLIB}
    texts = {p: t for p, t in (sources or []) if isinstance(t, str)}
    findings = _finding_rows_by_file(report)
    keys: list[SiteKey] = []
    requests = []
    for path, rule_id, line, matched in candidate_sites(report, sources):
        rule = rules[rule_id]
        state = _site_state(texts[path], line, path, findings.get(Path(path).name, []), rule)
        q = Noul(
            f"The rule `{rule.id}` ({rule.description}) matches `{matched}` on line "
            f"{line}. Is this match the bug a reported finding describes, in live "
            f"code that the rewrite would fix? A match inside a comment, or a call "
            f"whose result is already checked, is not.",
            true="rewriting this site fixes a reported bug",
            false="this site is not the bug; rewriting it changes nothing that matters")
        keys.append((path, rule_id, line))
        requests.append((state, {"isBug": q},
                         f"{jev_p9.P9}/autofix-patch.json#patches[file={path}]"
                         f".sites[{rule_id}:{line}]"))
    if not requests:
        return None
    out: dict[SiteKey, dict] = {}
    for key, r in zip(keys, jev.ask_many(requests, output_dir=output_dir,
                                         phase=jev_p9.PHASE), strict=True):
        a = r.get("isBug")
        if a is not None:
            out[key] = a.record(heuristicValue=True)
    return out or None


def run_autofix_patch(
    report: dict | None = None,
    sources: list[tuple[str, str]] | None = None,
    *,
    skip_tools: bool = False,
    output_dir: Path | None = None,
    decisions_dir: Path | None = None,
) -> AutofixPatch:
    """Emit the mechanical patches and write the artefact. The shell.

    *decisions_dir* is where the typed-model answers are recorded when the
    model is on (the p9 directory); it defaults to *output_dir*. (#3816)
    """
    _log("deriving mechanical remediation patches from the reported findings")
    verdicts = ask_site_verdicts(report, sources, output_dir=decisions_dir or output_dir)
    result = build_autofix_patch(report, sources, skip_tools=skip_tools,
                                 site_verdicts=verdicts)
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
