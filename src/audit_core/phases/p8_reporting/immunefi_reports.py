"""Phase 8 — one submission-ready bug report per finding, Immunefi-structured.

The consolidated ``report.md`` is an *audit* deliverable: one document covering
the whole engagement. A bounty submission is a different artefact — one report
per bug, in the structure the platform's triagers read — and assembling those by
hand from a 200 KB report is where a real finding quietly loses its payout.

Section order and content follow Immunefi's own guidance ("How to Submit Bug
Reports that Get Paid"):

    1. Title              — vulnerability class + impact, in one line
    2. Bug Description    — Brief/Intro (one paragraph), then Details
    3. Impact             — the loss, quantified where possible
    4. Risk Breakdown     — difficulty of exploitation + severity
    5. Recommendation     — how to fix or mitigate
    6. References         — contracts, docs, prior art
    7. Proof of Concept   — RUNNABLE exploit code

Two of that guide's rules are enforced here rather than left to the author,
because both are stated as outright rejection criteria:

* **A PoC must be runnable code, and it is inlined here.** Pseudocode, a list of
  steps, or a bare contract does not count, and a reference to a file in some
  repository is not a submission either — a triager should be able to read the
  exploit without cloning anything. The referenced file's source is embedded
  verbatim in the Proof of Concept section.
* **A runnable PoC is necessary but NOT sufficient.** Completeness is not
  validity: a finding whose attacker must already hold a privileged role is
  excluded by most programmes as insider risk, and one resting on a precondition
  the audit could not establish will be closed as unsubstantiated. Those are
  written but marked **needs argument**, never "ready" — see
  :func:`submission_readiness`.
* **A finding with no runnable PoC, or one that is out of scope, gets NO report
  at all.** Writing one would produce a document that reads like a submission
  but would be rejected on sight, and a directory full of them invites exactly
  the bulk-submission behaviour that gets a researcher rate-limited. Those
  findings are counted and listed in the index instead, so the omission is
  visible rather than silent.

The generator therefore refuses to make a submission look stronger than the
evidence behind it — and refuses to produce one at all where the evidence does
not exist.
"""

from __future__ import annotations

import posixpath
import re
from pathlib import Path, PurePosixPath

from audit_core.phases.p8_reporting.poc_prose import (
    normalise_poc_prose,
    retracted_wording,
)
from audit_core.phases.p8_reporting.submission_ids import (
    build_alias_map,
    poc_contract_name,
    poc_file_name,
    scan_internal_ids,
    scrub_submission,
    strip_poc_header,
    submission_filename,
)

__all__ = [
    "immunefi_report",
    "is_submittable",
    "submission_readiness",
    "write_immunefi_reports",
]

#: Minimum body lines before a section reads as "under three lines" thin.
_THIN_LINES = 3

#: PoC text that describes an exploit instead of being one. Immunefi rejects all
#: three explicitly, so a finding matching one is never marked submittable.
_NOT_RUNNABLE_RE = re.compile(
    r"\b(?:n/?a|not applicable|none|pseudo-?code|step-by-step|"
    r"see (?:the )?description|scaffold|stub|TODO|placeholder)\b",
    re.IGNORECASE)

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3,
                   "informational": 4, "info": 4}


def _text(value: object) -> str:
    return str(value or "").strip()


def _severity(finding: dict) -> str:
    return _text(finding.get("finalSeverity") or finding.get("severity")) or "unknown"


def is_submittable(
    finding: dict, *, affected_code_readable: bool = True,
) -> tuple[bool, list[str]]:
    """Whether the finding is ready to send, and every reason it is not.

    A missing runnable PoC is disqualifying on its own: Immunefi's guide calls
    the PoC "the section that whitehats most often fail to fill out correctly",
    and a submission without one is rejected regardless of how good the analysis
    is. The other checks mirror its stated rejection criteria.
    """
    blockers: list[str] = []
    poc = _text(finding.get("poc"))
    if not poc:
        blockers.append("no proof of concept: Immunefi rejects reports without one")
    elif _NOT_RUNNABLE_RE.search(poc):
        blockers.append(
            "the PoC is not runnable exploit code (pseudocode, a step list, a "
            "scaffold or an N/A note). Immunefi requires runnable code")
    if not _text(finding.get("impact")):
        blockers.append("no impact stated: there is nothing to price the bounty against")
    if not _text(finding.get("attackScenario")):
        blockers.append("no attack scenario / preconditions")
    if not _text(finding.get("recommendation")):
        blockers.append("no recommendation")
    # A report whose affected code could not be inlined is the same class of
    # omission as a missing PoC: the affected code IS the claim. 33 reports were
    # marked ready to submit to a bounty programme with no source in them.
    # (#3455)
    if not affected_code_readable:
        blockers.append(
            "the affected code could not be read, so the report cites a locus "
            "it does not show. Pass --source-root, or attach the file")
    body = _text(finding.get("description"))
    if body and len(body.splitlines()) < _THIN_LINES and len(body) < 200:
        blockers.append(
            "the description is under three lines. Immunefi rejects reports "
            "that short")
    # Every prose field blank is not four independent omissions, it is the
    # authoring step never having run — and the per-field reasons read as though
    # the findings were the problem. Name the step instead: on a real engagement
    # this produced 14 findings x 3 reasons and no indication of what to do
    # about it. (#3281)
    if not any(_text(finding.get(k))
               for k in ("impact", "attackScenario", "recommendation", "description")):
        blockers = [
            "no write-up authored: run prepare_report_writeups then "
            "apply_report_writeups (8C) before bug_reports; every prose field "
            "is blank, which is the authoring step not having run rather than a "
            "problem with the finding",
        ] + [b for b in blockers if "proof of concept" in b or "PoC" in b]
    return (not blockers), blockers


def _out_of_scope(finding: dict) -> str | bool:
    """True when the programme would not accept this finding at all.

    An out-of-scope or disputed finding is not a weak submission, it is a
    non-submission: sending it burns triager goodwill and, in bulk, is what gets
    a researcher rate-limited.
    """
    haystack = " ".join((
        _text(finding.get("status")), _text(finding.get("disputeStatus")),
        _text(finding.get("platformNotes")))).lower()
    return bool(re.search(r"out[- ]of[- ]scope|withdrawn|invalid|not applicable",
                          haystack))


#: Language marking a precondition the audit could NOT establish. A finding
#: resting on one of these is not wrong — but the submission must say so, or a
#: triager who checks will close it as unsubstantiated.
_UNVERIFIED_RE = re.compile(
    r"\b(?:unverified|not verified|could not (?:be )?(?:verify|verified|confirm|confirmed)|"
    r"out of (?:the )?(?:audited )?(?:source set|scope)|outside the audited|"
    r"not in(?: the)? scope|interface only|assumption to confirm|"
    r"was not available|never had|not demonstrated|cannot be reproduced)\b",
    re.IGNORECASE)

#: Evidence that a privileged-role attack ESCALATES past that role's intended
#: bound — the difference between "the admin can rug" (out of scope everywhere)
#: and "a compromised key escapes the control built to contain it" (in scope).
_ESCALATION_RE = re.compile(
    r"\b(?:defeats? the control|beyond (?:the )?intended|privilege escalation|"
    r"escalat\w*|compromised key|key compromise|bounds? the (?:operator|role)|"
    r"allowedInstrRoot|merkle root|timelock|guardian veto|blast radius)\b",
    re.IGNORECASE)


#: The label `_required_privilege` returns when no role is needed. A
#: `conditional …` label is deliberately NOT here: it states a precondition the
#: attack depends on, and rendering that as "any address can call it" is the
#: mislabelling an explicit `requiredPrivilege` exists to prevent.
_PERMISSIONLESS_PREFIX = "none, permissionless"

#: How an AUTHOR says "no role is needed" when writing `requiredPrivilege` by
#: hand. `_PERMISSIONLESS_PREFIX` is the label this module generates for itself;
#: an explicit field is the auditor's own prose and is returned VERBATIM by
#: `_required_privilege`, so the only forms `is_permissionless` used to accept
#: were the ones the framework wrote. On a 29-finding run every explicit value
#: opened with "None" ("None. Any address can submit the operation, …") and all
#: 28 submissions came back `needsArgument`, each advising that the attack may
#: be trusted-role abuse, on findings whose own field says the attacker needs
#: nothing. (#3772)
#:
#: Matching is on the OPENER only: "None beyond a deposit" and "None inside the
#: EntryPoint, because …" both state the role requirement first and qualify it
#: afterwards, so the qualifier is a precondition and not a role. A value that
#: opens with a role noun ("The aggregator must be staked …") never matches and
#: still raises the caveat, which is the whole point of the gate.
_NO_PRIVILEGE_OPENER_RE = re.compile(
    r"""^\s*(?:
          none
        | no\ (?:privilege|role|permission)s?
        | not\ privileged
        | unprivileged
        | permissionless
        | any(?:\ address|\ caller|\ account|\ EOA|one)
        | n\s*/\s*a | n\.\s*a\.
        | -
        )
        (?=$|[\s.,;:)\]/-])
    """,
    re.IGNORECASE | re.VERBOSE)


def is_permissionless(privilege: str) -> bool:
    """Whether *privilege* says the attacker needs no role. (#3671, #3772)

    One predicate, because there were two and they disagreed.
    `_trusted_role_concern` matched the label EXACTLY while `_risk_breakdown`
    matched its prefix, and `_required_privilege` does append a qualifier
    ("none, permissionless (prose also mentions: owner)"). So a finding the
    resolver had decided is permissionless-with-a-role-noun-nearby rendered
    "Any address can call it" AND the trusted-admin caveat, in the same
    document. That is #3281's regression -- an exact match where a tolerant one
    is required -- reappearing at a second site.

    It reappeared a THIRD time, because unifying the two sites kept the strict
    test: the predicate knew only the label this module generates, and an
    auditor writing "None." in `requiredPrivilege` -- the strongest available
    statement that no role is needed -- got the same verdict as "the contract
    owner". `_scope_and_preconditions` had already been given a tolerant opener
    test for this (#3281) and was the one site reading the field correctly, so
    the vocabulary now lives in one place and both agree. (#3772)
    """
    text = str(privilege or "").strip()
    if not text:
        return True
    return (text.casefold().startswith(_PERMISSIONLESS_PREFIX)
            or bool(_NO_PRIVILEGE_OPENER_RE.match(text)))


def permissionless_qualifier(privilege: str) -> str:
    """The "(prose also mentions: …)" tail, or ``""``. (#3671)

    Kept because it is the reader's cue that a role noun sits nearby, which is
    the #3290 case that mis-gated 6 of 9 permissionless findings.

    Only the GENERATED label carries this tail. An explicit field is free prose
    whose remainder is a sentence, not a parenthetical, and slicing
    ``len(_PERMISSIONLESS_PREFIX)`` characters off it returns a fragment cut
    mid-word. (#3772)
    """
    text = str(privilege or "").strip()
    if not text.casefold().startswith(_PERMISSIONLESS_PREFIX):
        return ""
    return text[len(_PERMISSIONLESS_PREFIX):].strip()


def _privilege_phrase(privilege: str) -> str:
    """*privilege* as it can be dropped INTO a sentence.

    The field is free prose and the auditor usually ends it with a full stop.
    Every site interpolated it mid-sentence anyway, so the reader got "must
    hold: None. Any address can submit the operation., and no escalation …":
    a stray ".," and a second ", and" clause running on from a value that
    already had one. Trailing punctuation comes off, and the caller puts the
    value at the END of its own sentence. (#3772)
    """
    return str(privilege or "").strip().rstrip(".,;: ")


def _trusted_role_concern(finding: dict) -> str:
    """Why this attack may be closed as trusted-role abuse, or "".

    A bug whose attacker must already hold a privileged role is excluded by most
    programmes as insider risk. It is only in scope when it escalates PAST that
    role's intended authority — and the submission has to make that argument, in
    those words, or a triager will read "the operator can do X" and close it.

    This never blocks a report; it says what must be argued before sending.
    """
    privilege = _required_privilege(finding)
    if is_permissionless(privilege) or privilege.strip() == "not recorded":
        return ""
    haystack = " ".join((
        _text(finding.get("attackScenario")), _text(finding.get("impact")),
        _text(finding.get("description")), _text(finding.get("rootCause"))))
    # The value ends the sentence it appears in, and the next clause starts a
    # new one. Interpolating this field mid-sentence produced a run-on with a
    # stray ".," in it, in a document a triager reads. (#3772)
    phrase = _privilege_phrase(privilege)
    if _ESCALATION_RE.search(haystack):
        return (
            f"the attacker must hold: {phrase}. The report cites a control "
            "this defeats, so the escalation argument exists. State it "
            "EXPLICITLY up front (a compromised key escaping the bound built to "
            "contain it), or a triager will read this as admin abuse and close it")
    return (
        f"the attacker must hold: {phrase}. The report argues no escalation "
        "past that role's intended authority. Most programmes exclude "
        "trusted-role abuse outright. Establish what bound is broken, or do "
        "not submit")


def _unverified_preconditions(finding: dict) -> list[str]:
    """Preconditions the audit could not establish, quoted from the finding."""
    out: list[str] = []
    for field in ("attackScenario", "impact", "poc", "description"):
        for m in _UNVERIFIED_RE.finditer(_text(finding.get(field))):
            snippet = _text(finding.get(field))
            lo = max(0, m.start() - 70)
            out.append("…" + snippet[lo:m.end() + 70].replace("\n", " ") + "…")
    # De-duplicate while preserving order; two fields often restate one caveat.
    # Written as an explicit loop rather than the `seen.add(x)`-in-a-condition
    # idiom: `set.add` returns None, so using it as a value is a type error.
    seen: set[str] = set()
    deduped: list[str] = []
    for item in out:
        if item not in seen:
            seen.add(item)
            deduped.append(item)
    return deduped[:4]


def submission_readiness(
    finding: dict, *, affected_code_readable: bool = True,
) -> tuple[str, list[str], list[str]]:
    """``(state, blockers, caveats)`` where state is ready / needs-argument / blocked.

    ``is_submittable`` only ever asked whether the report was COMPLETE — PoC
    present and runnable, impact stated, scenario recorded. It never asked
    whether the finding is VALID for a bounty: who the attacker has to be,
    whether the preconditions were established, whether the loss leg is even in
    scope. So a finding with a perfect passing PoC could be reported "ready to
    submit" on threat-model grounds that were never checked, and be closed as
    out-of-scope admin abuse on arrival. This closes that gap.
    """
    ok, blockers = is_submittable(
        finding, affected_code_readable=affected_code_readable)
    if _out_of_scope(finding):
        return "blocked", ["out of scope for the programme"], []
    if not ok:
        return "blocked", blockers, []
    caveats: list[str] = []
    concern = _trusted_role_concern(finding)
    if concern:
        caveats.append(concern)
    unverified = _unverified_preconditions(finding)
    if unverified:
        caveats.append(
            "the finding rests on precondition(s) the audit could NOT verify. "
            "State them in the submission rather than letting a triager find "
            "them: " + " | ".join(unverified))
    return ("needs-argument" if caveats else "ready"), [], caveats


def _section(title: str, body: str, *, missing: str) -> str:
    content = _text(body) or f"*{missing}*"
    return f"## {title}\n\n{content}\n"


def _brief_intro(details: str) -> str:
    """A genuine one-line lead-in, distinct from the full Details.

    The Brief/Intro and Details are separate fields, and a finished report reads
    badly when they are byte-identical — which is what `first paragraph` yields
    for the common case of a description written as a single multi-sentence
    paragraph. So: for a multi-paragraph description the first paragraph is
    already a natural intro; for a single paragraph, take the first sentence.
    Only a description that is itself one sentence coincides with Details — there
    is genuinely nothing shorter to say, and repeating it keeps the report
    self-contained rather than pointing the reader elsewhere.
    """
    details = (details or "").strip()
    if not details:
        return ""
    paragraphs = [p.strip() for p in details.split("\n\n") if p.strip()]
    if len(paragraphs) >= 2:
        return paragraphs[0]
    match = re.search(r"[.!?](?=\s)", details)
    return details[: match.end()].strip() if match else details


def _details_body(details: str, brief: str) -> str:
    """The Details text with the Brief/Intro not restated verbatim at its head.

    Making the two sections merely *differ* was not enough. For a multi-paragraph
    description ``_brief_intro`` lifts paragraph one verbatim, and Details then
    re-rendered the whole description — so every report opened with the same
    100-plus words twice, back to back. On one engagement that hit all nine
    High/Medium findings, and it is most of the redundancy a reader sees. (#3342)

    The single-paragraph case is de-duplicated too. There the Brief is the lead
    *sentence*, and Details used to re-render the whole paragraph — so the same
    opening sentence printed twice, back to back, at the head of every finding
    written as one paragraph (the common shape). That used to be left alone on a
    "dropping it starts Details mid-thought" argument, but the principal ruled
    the repeat a defect: Details now opens on the SECOND sentence. (#3342)

    The genuine one-sentence description is the sole exception. Stripping the
    Brief there leaves nothing, so Details keeps the whole sentence and coincides
    with its Brief, as before — there is genuinely nothing shorter to say, and
    the section must stay self-contained rather than point the reader elsewhere.
    """
    details = (details or "").strip()
    brief = (brief or "").strip()
    paragraphs = [p.strip() for p in details.split("\n\n") if p.strip()]
    if len(paragraphs) >= 2:
        if brief and paragraphs[0] == brief:
            return "\n\n".join(paragraphs[1:])
        return details
    # Single paragraph: the Brief is the lead sentence. Drop it so Details opens
    # on the next sentence — unless that leaves nothing, i.e. the description IS
    # just that one sentence, when the section keeps it whole. (#3342)
    if brief and details.startswith(brief):
        remainder = details[len(brief):].lstrip()
        if remainder:
            return remainder
    return details


def immunefi_report(finding: dict, *, meta: dict | None = None,
                    repo: Path | None = None,
                    roots: list[Path] | None = None,
                    aliases: dict[str, str] | None = None) -> str:
    """One finding as an Immunefi-structured markdown submission.

    *aliases* resolves internal ids into descriptions (:mod:`submission_ids`).
    This document is read in isolation through a submission form, so a reference
    to ``F-001`` points at nothing the reader can open, and the tier label
    ``C-01`` indexes a findings table that is not here either. Both are stripped
    from the assembled text on the way out. (#3466)
    """
    meta = meta or {}
    severity = _severity(finding)

    out: list[str] = []
    # 1. Title — class + impact on one line, which is the form triagers scan.
    # No id prefix: it indexed a table the reader of a standalone submission
    # does not have.
    out.append(f"# {_text(finding.get('title')) or 'Untitled finding'}\n")

    target = _text(meta.get("protocol") or meta.get("client"))
    line = [f"**Severity:** {severity}"]
    if finding.get("cwe"):
        line.append(f"**CWE:** {_text(finding.get('cwe'))}")
    if finding.get("swc"):
        line.append(f"**SWC:** {_text(finding.get('swc'))}")
    if target:
        line.append(f"**Target:** {target}")
    out.append(", ".join(line) + "\n")

    # 2. Bug Description — Brief/Intro then Details.
    #
    # A finding may carry its narrative in `description`, in `rootCause`, or in
    # both; reading only `description` for Details emitted "*no details
    # recorded*" for every finding whose content lives in `rootCause`, which is
    # most of them. Take whichever is populated, and only append the root cause
    # separately when it is genuinely additional text.
    description = _text(finding.get("description"))
    root_cause = _text(finding.get("rootCause"))
    details = description or root_cause
    brief = _brief_intro(details)
    body = _details_body(details, brief)
    out.append("## Bug Description\n")
    out.append("### Brief/Intro\n\n"
               + (brief or "*no summary recorded*") + "\n")
    out.append("### Details\n\n" + (body or "*no details recorded*") + "\n")
    if root_cause and root_cause != details:
        out.append("**Root cause**\n\n" + root_cause + "\n")
    if _text(finding.get("affectedCode")):
        out.append("**Affected code**\n\n"
                   + _embed_affected_code(finding, repo, roots) + "\n")

    # 3-5.
    out.append(_section(
        "Impact", _text(finding.get("impact")),
        missing="no impact recorded: a submission needs the loss quantified"))
    out.append(_section(
        "Risk Breakdown", _risk_breakdown(finding),
        missing="no risk breakdown recorded"))
    out.append(_section(
        "Recommendation", _text(finding.get("recommendation")),
        missing="no remediation recorded"))

    # 6. References.
    out.append(_section("References", _references(finding, meta),
                        missing="no references recorded"))

    # 7. Proof of Concept — the exploit CODE, never a pointer to it.
    out.append(
        "## Proof of Concept\n\n" + _embed_poc(finding, repo, roots) + "\n")
    out.append(
        "> Test against a mainnet fork only. Testing against mainnet or a "
        "public testnet is grounds for a permanent ban.\n")
    # 7b. Observed Result — the verbatim terminal output proving the PoC ran.
    # Omitted when unrecorded, so it never prints an empty section. (#3698)
    observed = _observed_result_section(finding)
    if observed:
        out.append(observed)
    # The boundary. Applied to the ASSEMBLED text rather than per-field: prose
    # reaches here from three phases of generators plus agent-authored
    # narrative, and a per-producer fix covers only the producers that exist
    # today. (#3466)
    return scrub_submission(
        "\n".join(out), aliases, tier_ids=True,
        poc_name=poc_contract_name(finding),
    )


#: A PoC reference names the file holding the exploit, e.g.
#: "RUNNABLE PoC: test/audit-core/PoC_DecodeInflation.t.sol - `forge test ...`".
_POC_PATH_RE = re.compile(r"([\w./-]+\.(?:t\.sol|sol|py|js|ts))")
#: The command to reproduce it, when the author recorded one INSIDE backticks
#: (the narrative form, e.g. "RUNNABLE PoC: test/X.t.sol - `forge test -vv`").
_POC_CMD_RE = re.compile(r"`(forge [^`]+|npx [^`]+|python[^`]*)`")
#: The same command as a bare, unbackticked run line. The p5/p6 `poc` field is
#: assembled as "<path> forge test --match-path <path> -vv" with no backticks
#: (#3698), so `_POC_CMD_RE` never matched it and the whole raw `poc` string was
#: mislabelled "Observed result". Match from the verb to end-of-line.
_POC_CMD_PLAIN_RE = re.compile(
    r"(forge (?:test|script|coverage|build|snapshot)\b[^\n`]*"
    r"|npx [^\n`]+|python[^\n`]*)")


def _extract_poc_command(poc: str) -> str | None:
    """The reproduce command from a `poc` field, backticked or bare. (#3698)

    Prefer the backticked narrative form; fall back to the bare run line the
    p5/p6 harness records. Returns None when the `poc` field is a file
    reference or prose with no command in it -- the caller then labels it
    neutrally rather than as observed output.
    """
    backticked = _POC_CMD_RE.search(poc)
    if backticked:
        return backticked.group(1).strip()
    bare = _POC_CMD_PLAIN_RE.search(poc)
    if bare:
        return bare.group(1).strip()
    return None


def _observed_result_section(finding: dict) -> str:
    """The verbatim `forge test` terminal output as its own section. (#3698)

    `observedResult` is the recorded evidence a PoC reproduced: the terminal
    output of the passing test, verbatim. `immunefi_reports` never read it, so
    the one artefact proving the exploit ran was absent from every Immunefi
    submission while the `poc` COMMAND string was mislabelled "Observed result"
    under Proof of Concept. Rendered here as a top-level section AFTER the PoC.

    Some findings record a short prose note ("POC UNVERIFIED - ...",
    "Demonstrated via ...") rather than captured output; those are rendered as
    prose, not inside a code fence. When nothing is recorded the section is
    omitted entirely rather than printed empty.
    """
    observed = _text(finding.get("observedResult"))
    if not observed:
        return ""
    is_prose = observed.startswith(("POC UNVERIFIED", "Demonstrated via"))
    body = observed if is_prose else f"```\n{observed}\n```"
    return "## Observed Result\n\n" + body + "\n"


def _has_runnable_poc(finding: dict) -> bool:
    poc = _text(finding.get("poc"))
    return bool(poc) and not _NOT_RUNNABLE_RE.search(poc)


#: The separator between the two line numbers of a locus range. An auditor
#: types either a hyphen or an en dash, so this PARSES the glyph out of
#: ``affectedCode``; it is never emitted. Held as its own literal so the
#: output-glyph guard can allow-list the site (a folded implicit concatenation
#: has no source form to key on).
_LOCUS_DASH = "[-–]"

#: A code locus inside ``affectedCode``: "src/Vault.sol:120-140", "src/Vault.sol:120",
#: or "src/Vault.sol:deposit()". The line form is what dedup.py already parses.
_LOCUS_RE = re.compile(
    r"([\w./-]+\.(?:sol|vy|py|rs|cairo|move|sw|fc|tact|ts|js))"
    rf":(?:(\d+)(?:\s*{_LOCUS_DASH}\s*(\d+))?|(\w+)\s*\(?\)?)")

#: Lines of context around a bare "file:120" reference, which names a line and
#: not a region. Enough to see the statement in its block without a page dump.
_LOCUS_CONTEXT = 6
#: Hard cap per locus. A finding that cites a 400-line range should still not
#: paste 400 lines in front of a triager.
_LOCUS_MAX_LINES = 60


def _block_end(lines: list[str], start: int, cap: int) -> int:
    """The line closing the brace block opened at ``start`` (1-indexed).

    A symbol reference names a function, so showing a fixed window from its
    declaration either cuts the body off or runs past it into the next one.
    Balancing braces gets the actual function for every brace language this
    repo handles. Falls back to ``cap`` when the block never closes, which is
    what an unbalanced or non-brace source looks like.
    """
    depth = 0
    opened = False
    for offset, line in enumerate(lines[start - 1:start - 1 + cap]):
        code = re.sub(r"//.*$", "", line)
        depth += code.count("{") - code.count("}")
        if "{" in code:
            opened = True
        if opened and depth <= 0:
            return start + offset
    return min(start + cap - 1, len(lines))


#: A declaration a cited line can sit inside, across the languages this repo
#: reports on. Anchored at line start so a call to `foo()` is not mistaken for
#: the definition of `foo`.
_DECLARATION_RE = re.compile(
    r"^\s*(?:function|def|fn|pub fn|pub\(crate\) fn|modifier|constructor|receive|fallback)\b")


def _enclosing_block(lines: list[str], cited: int) -> tuple[int, int]:
    """The declaration block containing 1-indexed ``cited``, or ``(0, 0)``.

    Scans back to the nearest declaration, then forward to its closing brace.
    The block is only returned when it actually contains the cited line, so a
    line sitting between two functions (a state variable, a constant) reports
    no block rather than the previous function.
    """
    for start in range(min(cited, len(lines)), 0, -1):
        if not _DECLARATION_RE.search(lines[start - 1]):
            continue
        end = _block_end(lines, start, _LOCUS_MAX_LINES)
        return (start, end) if start <= cited <= end else (0, 0)
    return (0, 0)


def _snippet(path: Path, start: int, end: int, lang: str) -> str:
    """A line-numbered fence for ``start..end``, clamped to the file."""
    lines = path.read_text().splitlines()
    start = max(1, min(start, len(lines)))
    end = max(start, min(end, len(lines)))
    if end - start + 1 > _LOCUS_MAX_LINES:
        end = start + _LOCUS_MAX_LINES - 1
        truncated = True
    else:
        truncated = False
    width = len(str(end))
    body = "\n".join(
        f"{n:>{width}}  {lines[n - 1]}" for n in range(start, end + 1))
    out = f"```{lang}\n{body}\n```"
    if truncated:
        out += (f"\n\n*Truncated at {_LOCUS_MAX_LINES} lines. "
                f"The full region is `{path.name}:{start}` onward.*")
    return out


#: Where the sources may sit relative to the root a human passes. p4 records a
#: path relative to the PROJECT, and a nested layout (`<repo>/contracts/` holding
#: the Hardhat/Foundry project) is normal in the Web3Bugs corpus and common in
#: monorepos -- so resolving against the outer root alone failed for every
#: finding, uniformly, behind a placeholder polite enough to look intentional.
#: (#3455)
_SOURCE_ROOT_CANDIDATES: tuple[str, ...] = (
    ".", "contracts", "src", "packages", "protocol",
)


def source_roots(repo: Path | None, scope: dict | None = None) -> list[Path]:
    """Roots to resolve a finding's `affectedCode` path against. (#3455)

    The explicit `sourceRoot` / `projectRoot` a scope records comes first, then
    the conventional nestings. First existing hit wins at read time.
    """
    if repo is None:
        # No workspace to resolve against, so nothing can be concluded about
        # whether the code is readable. An empty list means "do not check".
        return []
    roots: list[Path] = []
    target = (scope or {}).get("target") if isinstance(scope, dict) else None
    for key in ("sourceRoot", "projectRoot", "srcRoot"):
        declared = (target or {}).get(key) if isinstance(target, dict) else None
        if isinstance(declared, str) and declared.strip():
            roots.append(Path(repo) / declared.strip())
    roots.extend(Path(repo) / c for c in _SOURCE_ROOT_CANDIDATES)
    seen: set[str] = set()
    out: list[Path] = []
    for r in roots:
        key = str(r)
        if key not in seen:
            seen.add(key)
            out.append(r)
    return out


def affected_code_readable(finding: dict, roots: list[Path]) -> bool:
    """Whether every locus in ``affectedCode`` resolves under some root. (#3455)

    True when the finding cites no code at all: nothing to fail to show.
    """
    if not roots:
        return True  # no workspace supplied: nothing to check against
    raw = _text(finding.get("affectedCode"))
    if not raw:
        return True
    loci = _LOCUS_RE.findall(raw)
    if not loci:
        return True
    return all(_resolve_source(rel, roots) is not None for rel, *_ in loci)


def _resolve_source(rel: str, roots: list[Path]) -> Path | None:
    """First root under which *rel* exists, or ``None``. (#3455)"""
    for root in roots:
        candidate = root / rel
        if candidate.is_file():
            return candidate
    return None


def _embed_affected_code(
    finding: dict, repo: Path | None, roots: list[Path] | None = None,
) -> str:
    """The cited code itself, not only a reference to it.

    ``affectedCode`` carried a locus and nothing else ("src/Vault.sol:120-140"),
    so a reader had to clone the repository and open the file to see the bug.
    That is the same failure ``_embed_poc`` exists to prevent, and it applies
    harder here: the affected code is the *claim*, and a claim a triager cannot
    read without leaving the document is a claim they will discount.

    The reference is kept above each snippet, because it is what a reader greps
    for and what ``dedup.py`` parses. When the file cannot be read the locus
    still renders and the gap is stated, rather than silently dropping to a
    reference-only section that looks intentional.
    """
    raw = _text(finding.get("affectedCode"))
    if not raw:
        return ""

    parts: list[str] = [raw]
    seen: set[tuple[str, int, int]] = set()
    candidates = roots if roots is not None else source_roots(repo)
    for rel, start_s, end_s, symbol in _LOCUS_RE.findall(raw):
        resolved = _resolve_source(rel, candidates)
        path = resolved or ((Path(repo) / rel) if repo else Path(rel))
        try:
            lines = path.read_text().splitlines()
        except OSError:
            parts.append(
                f"> `{rel}` could not be read under any of "
                f"{', '.join(str(r) for r in candidates[:4])}, so the code is "
                f"not inlined here. Name the project root with --source-root, "
                f"or attach the file.")
            continue

        if start_s and end_s:
            start, end = int(start_s), int(end_s)
        elif start_s:
            # A bare "file:120" names a line, not a region. Prefer the function
            # that CONTAINS it: a fixed window around the line cuts off mid
            # statement and can show more of the neighbouring function than of
            # the one the finding is about. Fall back to the window when no
            # enclosing declaration is found (a constant, a state variable).
            cited = int(start_s)
            start, end = _enclosing_block(lines, cited)
            if start == 0:
                start = max(1, cited - _LOCUS_CONTEXT)
                end = cited + _LOCUS_CONTEXT
        else:
            # A symbol reference ("deposit()"). Anchor on its declaration.
            declaration = re.compile(
                rf"^\s*(?:function|def|fn|pub fn|modifier)\s+{re.escape(symbol)}\b")
            hit = next(
                (i for i, line in enumerate(lines, 1) if declaration.search(line)),
                None)
            if hit is None:
                parts.append(
                    f"> `{symbol}` was not found in `{rel}`, so the code is not "
                    "inlined here. The reference may be stale.")
                continue
            start, end = hit, _block_end(lines, hit, _LOCUS_MAX_LINES)

        key = (rel, start, end)
        if key in seen:
            continue
        seen.add(key)
        lang = "solidity" if rel.endswith(".sol") else Path(rel).suffix.lstrip(".")
        # The heading names the range actually shown, which is not always the
        # range cited: a bare "file:120" is widened to a context window, and the
        # cited line is still printed above. A heading that named the citation
        # while the fence started elsewhere read as an off-by-N.
        shown = f"{rel}:{start}" if start == end else f"{rel}:{start}-{end}"
        parts.append(f"`{shown}`\n\n" + _snippet(path, start, end, lang))
    return "\n\n".join(parts)


def _exported_poc_path(rel: str, finding: dict) -> str:
    """*rel* with its candidate-numbered basename swapped for the export name.

    The attached test is the artefact a judge runs, and both its filename and
    its ``--match-contract`` argument carried ``Exploit_CAND_002``. Only the
    basename changes; the directory is left alone so a reader who does have the
    workspace can still find the original. (#3466)
    """
    parent, _, base = rel.rpartition("/")
    if not _EXPORTED_POC_RE.match(base):
        return rel
    exported = poc_file_name(finding)
    return f"{parent}/{exported}" if parent else exported


#: p6's scaffold basename, e.g. ``Exploit_CAND_002.t.sol``.
_EXPORTED_POC_RE = re.compile(r"Exploit_[A-Za-z]+_\d{1,4}\.(?:t\.)?sol$")


#: Path-shaped PoC references this run could not read, accumulated across the
#: renders of one `bug_reports` call. A stub in a submission is a real problem
#: worth flagging, and "0 stubs emitted" versus "15 stubs emitted" was only
#: recoverable by grepping the markdown. (#3619)
_POC_UNREAD: list[str] = []


def poc_file_references(poc: str) -> list[str]:
    """Path-shaped file references in PoC prose. Pure. (#3619)

    A genuine PoC reference produced by this pipeline always carries a
    directory component — `test/p6/P6_Emission.t.sol`,
    `test/audit-core-poc/…`. A BARE filename is the contract the exploit
    attacks, which every well-written PoC narrative names, and treating it as a
    path put "the PoC file `FeePoolV0.sol` could not be read from the audit
    workspace" into 15 Immunefi submissions — telling a triager the exploit code
    is missing while it is inlined three paragraphs up.

    Resolving against `source_roots` does NOT fix that case, and it is worth
    stating before someone tries: `_resolve_source` joins `root / rel`, and a
    bare filename resolves under none of the roots because the real path is
    `projects/mochi-core/contracts/feePool/FeePoolV0.sol` and no root is that
    deep. The fix is to stop treating it as a path.
    """
    out: list[str] = []
    for rel in dict.fromkeys(_POC_PATH_RE.findall(str(poc or ""))):
        if "/" not in rel:
            continue  # a bare filename is prose about a contract, not a path
        out.append(rel)
    return out


def _names_inlined_file(rel: str, inlined: list[Path]) -> bool:
    """Is *rel* another spelling of a file already inlined here? (#3697)

    PoC prose names its own exploit twice: once as the absolute path it was
    written to, and again inside the reproduce command as the
    `--match-path test-bridge/BridgeMintStrand.t.sol` argument, which is
    relative to the harness working directory. Only the first resolves, so the
    second read as a PoC file this run could not find, and 18 of 27 Datamine
    submissions carried "the exploit code is missing: attach it before sending"
    directly beneath the 400 lines of exploit code.

    Matching on trailing path components rather than on the string is what
    makes the two spellings meet. Resolving the relative one instead would be
    worse: it would find the same file under a second root and inline the
    exploit TWICE.
    """
    ref = PurePosixPath(posixpath.normpath(rel)).parts
    for path in inlined:
        have = PurePosixPath(posixpath.normpath(path.as_posix())).parts
        if len(ref) <= len(have) and have[len(have) - len(ref):] == ref:
            return True
    return False


def _unread_poc_notes(unread: list[str], inlined: list[Path]) -> list[str]:
    """What to say about PoC path references that would not read. (#3697)

    The hard warning claims THIS finding ships no exploit code, so it is only
    true when nothing was inlined -- that case is real, and `_POC_UNREAD`
    exists to make it countable rather than greppable (#3619). Once the
    exploit is inlined, a further unreadable path is supporting material: a
    corroborating test, a harness fixture, or the audited contract itself.
    Datamine cited `bridge/fluxL2.sol` that way, and calling a target contract
    the missing exploit code was false twice over.

    Such a reference is still stated, never dropped, because a triager who
    wants the fixture should learn it exists. It just does not claim the
    submission is incomplete, and it does not enter the count.
    """
    notes: list[str] = []
    for rel in unread:
        if _names_inlined_file(rel, inlined):
            continue  # the same file, under the spelling that did not resolve
        if inlined:
            notes.append(
                f"> `{rel}` is cited by the PoC narrative and is not under any "
                "source root this run tried, so it is not inlined. It is "
                "supporting material: the exploit code for this finding is "
                "inlined above.")
            continue
        _POC_UNREAD.append(rel)
        notes.append(
            f"> The PoC file `{rel}` could not be read from the audit "
            "workspace, so its source is not inlined. A submission must "
            "carry the exploit code itself: attach it before sending.")
    return notes


def _embed_poc(
    finding: dict, repo: Path | None, roots: list[Path] | None = None,
) -> str:
    """The PoC section: the exploit's SOURCE, not a reference to it.

    Immunefi requires runnable exploit code *in the submission* — a triager
    should not have to clone a repository to read it. The referenced file is
    inlined verbatim, with the reproduce command and the recorded result above
    it. If the file cannot be read the gap is stated, because a submission that
    merely gestures at a PoC is the exact failure the guide calls out.
    """
    poc = _text(finding.get("poc"))
    if not poc:
        return "*none recorded*"

    parts: list[str] = []
    cmd = _extract_poc_command(poc)
    if cmd:
        parts.append(f"**Reproduce**\n\n```bash\n{cmd}\n```")
    else:
        # No command to run: the `poc` field is a bare file reference or prose.
        # Label it neutrally. It was previously appended under "Observed
        # result", which was wrong for a command AND wrong for a path -- the
        # real observed output lives in `observedResult`, rendered by
        # `_observed_result_section`. (#3698)
        parts.append(f"**PoC file**\n\n{poc}")

    # Resolved through `source_roots` like `_embed_affected_code` does, so the
    # two readers of a repo-relative path agree. (#3619, #3455)
    candidates = roots if roots is not None else source_roots(repo)
    # Two passes, because whether an unreadable reference is a MISSING EXPLOIT
    # or a cross-reference depends on what the other references inlined, and
    # the exploit is not always cited first. (#3697)
    inlined: list[Path] = []
    unread: list[str] = []
    for rel in poc_file_references(poc):
        resolved = _resolve_source(rel, candidates)
        path = resolved or ((Path(repo) / rel) if repo else Path(rel))
        try:
            source = path.read_text()
        except OSError:
            unread.append(rel)
            continue
        inlined.append(path)
        lang = "solidity" if rel.endswith(".sol") else Path(rel).suffix.lstrip(".")
        # The generated `// PoC for CAND-002 (F-005): ...` header sits INSIDE
        # the Solidity source and carries both namespaces at once, so the scrub
        # over assembled markdown would rewrite it into a comment that reads as
        # if it were written by hand. Drop the line instead. (#3466)
        body = strip_poc_header(source).rstrip()
        # The inlined comments, assertion messages and log labels are read as
        # part of the argument, so they get the report's own dash policy. Only
        # those spans: the assertion beside a message is bit-identical
        # afterwards, because changing what a test asserts is falsifying
        # evidence. (#3496)
        body, _dashes = normalise_poc_prose(body)
        parts.append(
            f"**Exploit code: `{_exported_poc_path(rel, finding)}`**"
            f"\n\n```{lang}\n{body}\n```")
    parts += _unread_poc_notes(unread, inlined)
    return "\n\n".join(parts)


def superseded_texts(finding: dict) -> list[str]:
    """Wording this finding has retracted, from its correction history. (#3496)

    `justificationHistory` is written by `apply_severity_decisions` when a later
    phase corrects an earlier conclusion (#3491). The two are the same bug in
    two artefacts: evidence retracts a claim, and one copy of it does not get
    the message. A prior title counts too -- the reported case was a PoC label
    built from a title that had since been corrected.
    """
    out: list[str] = []
    history = finding.get("justificationHistory")
    if isinstance(history, list):
        out += [
            _text(row.get("supersededText"))
            for row in history if isinstance(row, dict)
        ]
    for key in ("previousTitle", "supersededTitle"):
        out.append(_text(finding.get(key)))
    return [t for t in out if t]


def poc_retracted_wording(
    finding: dict, repo: Path | None,
) -> list[dict]:
    """PoC prose still asserting something this finding retracted. (#3496)

    Reported, never rewritten: a stale assertion label usually means the PoC
    needs re-running against the corrected model, and quietly relabelling it
    would hide the contradiction instead of resolving it.
    """
    superseded = superseded_texts(finding)
    if not superseded:
        return []
    out: list[dict] = []
    poc = _text(finding.get("poc"))
    for rel in dict.fromkeys(_POC_PATH_RE.findall(poc)):
        path = (Path(repo) / rel) if repo else Path(rel)
        try:
            source = path.read_text()
        except OSError:
            continue
        for hit in retracted_wording(source, superseded):
            out.append({**hit, "file": rel})
    return out


def _ends_sentence(text: str) -> str:
    """Close a field that is about to be read as a sentence.

    The risk breakdown used to drop these values into table cells, where a
    missing full stop is invisible. In prose it is not, and several of the
    fields (``_complexity`` in particular) already end in one.
    """
    text = text.strip()
    return text if not text or text[-1] in ".!?" else text + "."


def _risk_breakdown(finding: dict) -> str:
    """Severity plus the things a triager uses to price the bounty.

    Immunefi assesses exploitation difficulty under its own Vulnerability
    Severity Classification System, so a bare severity label is not a risk
    breakdown. This states, in the order a triager reads them: the severity and
    what it means for the asset, the preconditions an attacker must already
    satisfy, the capital and access required, and whether the result reproduces
    deterministically. Confidence is deliberately absent. It is an internal
    audit signal, and volunteering "medium confidence" to a triager invites a
    down-triage of a finding that ships with a passing PoC.

    One statement per line, not a table. The old shape was a HEADERLESS
    two-column table (``| | |``), which is a layout hack and not data: five
    rows, each one label against one sentence. Nothing in it is tabular,
    because there is exactly one value per label and no column to read down and
    compare. This section renders once per finding, so a nine-finding report
    carried nine of those grids, and a triager got a stack of stubs where the
    argument for the severity should be.

    The facts keep their order and each keeps its own line. A line break is the
    part worth holding on to: a triager checks these one at a time, and running
    them together into a paragraph makes the reader do the splitting. Markdown
    collapses a single newline, so the list markers are what actually hold the
    breaks.
    """
    severity = _severity(finding)
    facts: list[str] = []
    impact = _one_liner(_text(finding.get("impact")))
    if impact:
        facts.append(_ends_sentence(impact))

    privilege = _required_privilege(finding)
    if is_permissionless(privilege):
        # Keep the "(prose also mentions: …)" qualifier when the inference was
        # not clean. It is the reader's cue that a role noun sits nearby, which
        # is exactly the #3290 case that mis-gated 6 of 9 permissionless
        # findings, so dropping it would hide the one signal that caught it.
        qualifier = permissionless_qualifier(privilege)
        facts.append(
            "Any address can call it, with no privileged role"
            + (f" {qualifier}" if qualifier else "") + ".")
    elif privilege == "not recorded":
        facts.append("The privilege an attacker needs is not recorded.")
    else:
        facts.append(f"An attacker must already hold {_privilege_phrase(privilege)}.")

    complexity = _complexity(finding)
    facts.append(
        "Attack complexity is not recorded." if complexity == "not recorded"
        else _ends_sentence(complexity))

    facts.append(
        "The PoC below passes on every run."
        if _has_runnable_poc(finding)
        else "No runnable PoC accompanies this finding, so reproducibility is "
             "not established.")

    out = [f"**{severity} severity.**", "\n".join(f"- {f}" for f in facts)]
    scenario = _text(finding.get("attackScenario"))
    if scenario:
        out.append("**Attack scenario and preconditions**")
        out.append(scenario)
    else:
        out.append(
            "*No attack scenario recorded. Exploitation difficulty cannot be "
            "assessed, and a submission without it will be down-triaged.*")
    scope = _scope_and_preconditions(finding)
    if scope:
        out.append(scope)
    return "\n\n".join(out)


def _scope_and_preconditions(finding: dict) -> str:
    """The in-scope argument, written INTO the report as standing content.

    A finding gated on a privileged role, or resting on a precondition the audit
    could not establish, needs that argument made in the report itself — not
    parked in an author-facing "argue this before sending" banner that a reader
    of the finished report never benefits from. This states, declaratively:
    whether the privileged path is a genuine escalation or a trusted-role /
    centralization risk, and any precondition carried as an assumption. Returns
    "" when the finding is permissionless and self-contained (nothing to argue).
    """
    parts: list[str] = []
    privilege = _required_privilege(finding)
    # Case- and whitespace-folded: ``_required_privilege`` returns the auditor's
    # own words verbatim (deliberately — the renderer must not overrule an
    # explicit field with a keyword guess), so the value reaching this test is
    # free text. A capitalised "None …" failed ``startswith`` and flipped
    # ``role_gated`` on, stamping four permissionless High findings with "reported
    # as a trusted-role / centralization risk" — which on a contest triage is the
    # difference between a paid High and an out-of-scope note. (#3281)
    # "conditional …" stays here and NOT in `is_permissionless`: it states a
    # precondition, so there is no role to argue about, but rendering it as
    # "any address can call it" is the mislabelling the explicit field exists to
    # prevent. Everything else defers to the one absence vocabulary. (#3772)
    role_gated = (privilege != "not recorded"
                  and not privilege.strip().casefold().startswith("conditional")
                  and not is_permissionless(privilege))
    if role_gated:
        haystack = " ".join((
            _text(finding.get("attackScenario")), _text(finding.get("impact")),
            _text(finding.get("description")), _text(finding.get("rootCause"))))
        if _ESCALATION_RE.search(haystack):
            parts.append(
                "This attack requires the caller to hold "
                f"**{_privilege_phrase(privilege)}**, and it is in scope "
                "because it escapes that role's intended authority. The "
                "finding defeats a control the role was never meant to bypass (see "
                "the mechanism above), so it is an escalation, not sanctioned "
                "trusted-role use.")
        else:
            parts.append(
                "This attack requires the caller to hold "
                f"**{_privilege_phrase(privilege)}**. No escalation past that "
                "role's intended authority is claimed, so it is "
                "reported as a trusted-role / centralization risk: the trust "
                "assumption it depends on, stated so the reader can weigh it.")
    for pre in _unverified_preconditions(finding):
        parts.append(
            "It rests on a precondition the audit could **not** verify, carried "
            f"here as an assumption, not an established fact: {pre}")
    if not parts:
        return ""
    return "**Scope and preconditions**\n\n" + "\n\n".join(parts)


#: Phrases in a scenario/impact that name a privilege an attacker could use.
#:
#: Each entry is ``(label, identifier_rx, bare_noun_rx)``. *identifier_rx* holds the
#: code-shaped forms (``onlyOwner``, ``PAUSER_ROLE``, ``Ownable``) which can only
#: mean the access-control construct, so they match anywhere. *bare_noun_rx* holds
#: the plain English role nouns, which are ambiguous: in a protocol where the role
#: word is also *domain vocabulary* a bare match says nothing about authorisation.
#:
#: That ambiguity was a live mis-report. On an NFT-rental target, prose like "the
#: card owner's entire deposit" and "constrains the price only for the current
#: owner" tripped ``\bowner\b``, so **6 of 9 genuinely permissionless findings**
#: rendered ``| Required privilege | owner / admin |`` and ``bug_reports`` filed
#: them as ``needsArgument`` advising *"Most programmes exclude trusted-role abuse
#: outright … or do not submit"* — telling the auditor to withhold real bugs, in
#: documents whose own impact paragraph said "permissionless". A bare noun now
#: counts only near an authorisation cue. (#3290)
_PRIVILEGE_PATTERNS = (
    ("risk manager / timelock", r"riskManagerTimelock", r"risk[- ]manager"),
    ("operator (mechanic or security council)", r"", r"\boperator\b|mechanic"),
    ("accounting agent", r"isAccountingAuthorized", r"accounting agent"),
    ("minter", r"MinterRole|onlyMinter|MINTER_ROLE", r"\bminter\b"),
    ("pauser", r"PAUSER_ROLE|onlyPauser", r"\bpauser\b"),
    ("guardian", r"onlyGuardian|GUARDIAN_ROLE", r"\bguardian\b"),
    ("keeper", r"onlyKeeper|KEEPER_ROLE", r"\bkeeper\b"),
    ("owner / admin", r"onlyOwner|DEFAULT_ADMIN|Ownable|onlyAdmin|ADMIN_ROLE",
     r"\bowner\b|\badmin\b"),
    ("governance / admin", r"onlyGovernance|GOVERNOR_ROLE|onlyGovernor",
     r"\bgovernance\b|\bDAO\b"),
)

#: Constructions in which a role noun names *some other party* rather than gating
#: the caller. Gating stays the default — a false "requires privilege" only asks
#: the auditor for an escalation argument, whereas wrongly reading a trusted-role
#: bug as permissionless is the more dangerous error — so only these specific
#: third-party shapes are carved out:
#:
#: * a possessive (``the card owner's deposit``, ``owners' balances``) — the role
#:   is who the value belongs to, not who must call;
#: * a benefactive/partitive lead-in (``only for the current owner``, ``any of the
#:   owners``, ``each owner``) — the role is the affected party.
#:
#: These are the two shapes that made 6 of 9 permissionless Reality Cards findings
#: render as ``owner / admin``. (#3290)
_THIRD_PARTY_POSSESSIVE_RE = re.compile(r"^\s*(?:'s\b|s'|’s\b)", re.IGNORECASE)
#: Only genuine prepositions/quantifiers count as a third-party lead-in. A bare
#: article must NOT: "a minter calls sendTransfer" names the *actor*, so treating
#: "a" as third-party wording suppressed a real trusted-role detection.
_THIRD_PARTY_LEADIN_RE = re.compile(
    r"(?:\bfor|\bof|\bto|\bany|\bevery|\beach|\bwhose|\bbelonging to)\s+"
    r"(?:the\s+|a\s+|current\s+|card\s+|token\s+|original\s+|incumbent\s+)*$",
    re.IGNORECASE,
)


def _bare_noun_is_gating(haystack: str, bare_rx: str) -> bool:
    """True when a bare role noun in *haystack* gates the caller.

    Gating is the default. An occurrence is discounted only when it sits in a
    third-party construction; the noun counts as gating as soon as *one*
    occurrence is not discounted, because a finding may mention the role
    innocuously ("the card owner's deposit") before stating the real gate.
    """
    if not bare_rx:
        return False
    for m in re.finditer(bare_rx, haystack, re.IGNORECASE):
        after = haystack[m.end():m.end() + 4]
        before = haystack[max(0, m.start() - 40):m.start()]
        if _THIRD_PARTY_POSSESSIVE_RE.match(after):
            continue
        if _THIRD_PARTY_LEADIN_RE.search(before):
            continue
        return True
    return False


#: Recorded actor metadata that means "no role required". These are the fields
#: the p4 review lanes and p7 prep FILL, as opposed to the prose they write.
_UNPRIVILEGED_MARKERS = frozenset({
    "permissionless", "untrusted", "unprivileged", "anyone", "none",
})

#: …and that means a role IS required.
_PRIVILEGED_MARKERS = frozenset({
    "privileged", "trusted", "restricted-trusted", "admin", "owner",
})


def _recorded_access(finding: dict) -> str:
    """``permissionless`` | ``privileged`` | ``""`` from RECORDED fields. (#3539)

    p7 resolves an access level from the finding's actor metadata and stores it;
    the p4 lanes record whether the locus is role-gated. Both are structured
    statements about who can mount the attack, and both outrank a keyword hit in
    free text — where "admin" appears precisely because the write-up is
    explaining what the attacker does *not* need.
    """
    for key in ("access", "accessLevel", "privilegeFlag", "actorTrustLevel"):
        value = _text(finding.get(key)).strip().lower()
        if value in _UNPRIVILEGED_MARKERS:
            return "permissionless"
        if value in _PRIVILEGED_MARKERS:
            return "privileged"
    return ""


def _poc_proves_permissionless(finding: dict) -> bool:
    """Whether a PASSING PoC establishes the attack needs no role. (#3539)

    Dispositive when it holds: the exploit ran, and nothing in the finding's
    recorded metadata says the attacker held a role. A PoC that merely exists is
    not enough — an unimplemented scaffold reverts by construction — so only a
    ``verified`` run counts, which is the verdict 6B.2b produces.

    Read from ``pocVerified`` as well as from a ``poc`` dict. This ran only on
    the dict, and 8A's ``_poc_to_text`` flattens p6's ``{file, command,
    expectedOutput, verified, scaffold}`` to prose before it reaches the
    report — all 29 findings on the reported run had ``poc`` as a string, so
    the route was unreachable on the artefact it targets. (#3671)
    """
    poc = finding.get("poc")
    verified = bool(finding.get("pocVerified")) or bool(
        isinstance(poc, dict) and poc.get("verified"))
    if not verified:
        return False
    return _recorded_access(finding) != "privileged"


def _required_privilege(finding: dict) -> str:
    """Every role the recorded scenario says could mount the attack.

    An explicit ``requiredPrivilege`` / ``privilege`` field on the finding is
    authoritative and returned verbatim — the audit knows the gating role, and
    the renderer must not overrule it with a keyword guess (the guess omits any
    role not in the pattern list, e.g. a token whose only role is the minter,
    and can even mislabel a conditional finding as permissionless). Only when no
    such field is set does the heuristic below run as a fallback.

    Picking a single label misreports a finding reachable by more than one role:
    naming only the *most* privileged overstates the barrier, and naming only the
    least understates what an operator can also do. A triager needs the actual
    set, so all matches are listed, least-privileged first — that ordering puts
    the easiest path, which is what prices the bounty, at the front.
    """
    explicit = _text(finding.get("requiredPrivilege") or finding.get("privilege"))
    if explicit:
        return explicit
    # RECORDED metadata and a PASSING PoC both outrank the prose scan. The
    # keyword heuristic fires on `admin` appearing anywhere in the write-up,
    # which is guaranteed in any finding that discusses the trust model — so on
    # one run four permissionless findings, including a Critical extracting 90%
    # of the pool from a fresh address and a brick costing 1 wei, were annotated
    # "the attacker must hold: owner / admin". That annotation is the single
    # most common reason a submission is invalidated as trusted-admin, in the
    # artefact whose whole purpose is submission: it advises against submitting
    # valid Criticals. A PoC that executes from an unprivileged address settles
    # the question and is already on disk. (#3539)
    if _poc_proves_permissionless(finding):
        return "none, permissionless"
    recorded = _recorded_access(finding)
    if recorded == "permissionless":
        return "none, permissionless"
    haystack = " ".join((
        _text(finding.get("attackScenario")), _text(finding.get("impact")),
        _text(finding.get("description")), _text(finding.get("rootCause"))))
    if not haystack:
        return "not recorded"
    # An UNNEGATED explicit permissionless claim outranks the noun heuristic. It
    # used to be checked only *after* the role scan, so a bare domain-vocabulary
    # "owner" silently beat the finding's own statement that the attack needs no
    # privilege. A statement about the required privilege is better evidence than
    # a keyword hit, so consult it first. (#3290)
    def _claims_permissionless() -> bool:
        for m in re.finditer(r"permissionless|unprivileged", haystack, re.IGNORECASE):
            before = haystack[max(0, m.start() - 24):m.start()].lower()
            if not re.search(r"\bnot\b|n't|\bnever\b|\bno longer\b", before):
                return True
        return False

    # A code-shaped identifier is unambiguous; a bare role noun counts only when an
    # authorisation cue binds it to the caller.
    found = [
        label
        for label, ident_rx, bare_rx in reversed(_PRIVILEGE_PATTERNS)
        if (ident_rx and re.search(ident_rx, haystack))
        or _bare_noun_is_gating(haystack, bare_rx)
    ]
    if found and _claims_permissionless():
        # Both signals fired. The finding's own words win, but the roles are
        # surfaced so a triager can see what the prose brushed against.
        return "none, permissionless (prose also mentions: " + ", ".join(found) + ")"
    if found:
        return " or ".join(found)
    if _claims_permissionless():
        return "none, permissionless"
    return "not recorded"


# The risk-breakdown table is meant to be scannable at a glance.
_ROW_CHARS = 180


def _one_liner(text: str, limit: int = _ROW_CHARS) -> str:
    """First sentence of *text*, bounded, for a table cell.

    Taking ``splitlines()[0]`` assumed the impact was written as a short lead
    line. A single-paragraph impact has no newline, so the whole thing — 900
    characters on a real report — landed inside one table cell and destroyed the
    table it was meant to summarise. (#3281)
    """
    lead = " ".join(text.split())
    if not lead:
        return ""
    # Sentence end = period followed by a space and a capital, so "0.833." and
    # "e.g." do not split the line.
    m = re.search(r"\.\s+(?=[A-Z(`])", lead)
    if m and m.start() + 1 <= limit:
        return lead[:m.start() + 1]
    if len(lead) <= limit:
        return lead
    cut = lead.rfind(" ", 0, limit)
    return lead[:cut if cut > 0 else limit].rstrip(",;:") + "…"


def _complexity(finding: dict) -> str:
    haystack = " ".join((
        _text(finding.get("attackScenario")), _text(finding.get("description"))))
    if re.search(r"flash[- ]loan|sandwich|same[- ]block|atomic", haystack,
                 re.IGNORECASE):
        return "Single transaction: atomic, no capital held across blocks"
    if re.search(r"multi[- ]block|over (?:several|multiple) blocks|wait",
                 haystack, re.IGNORECASE):
        return "Multi-block: requires the state to persist between transactions"
    if _has_runnable_poc(finding):
        return "Low: a single call with crafted calldata. See the PoC"
    return "not recorded"


def _references(finding: dict, meta: dict) -> str:
    refs: list[str] = []
    if _text(finding.get("affectedCode")):
        refs.append(f"- Affected code: {_text(finding.get('affectedCode'))}")
    for key, label in (("repositoryUrl", "Repository"),
                       ("competitionUrl", "Programme")):
        if _text((meta.get("source") or {}).get(key)):
            refs.append(f"- {label}: {_text((meta.get('source') or {})[key])}")
    for key, label in (("cwe", "CWE"), ("swc", "SWC")):
        if _text(finding.get(key)):
            refs.append(f"- {label}: {_text(finding.get(key))}")
    return "\n".join(refs)


def write_immunefi_reports(
    report: dict, output_dir: Path, *, repo: Path | None = None,
    include_informational: bool = False,
    scope: dict | None = None,
    source_root: str = "",
) -> dict:
    """Write one Immunefi-structured report per SUBMITTABLE finding, + an index.

    A finding without a runnable PoC, or one excluded as out of scope, gets no
    report at all. Emitting one would produce a document that reads like a
    submission but would be rejected on sight — and a directory of 61 such files
    invites exactly the bulk-submission behaviour that gets a researcher banned.
    They are counted and listed in ``excluded`` instead, so the omission is
    visible rather than silent.

    *source_root* names the project root when it is not the repo root: p4
    records paths relative to the PROJECT, and a nested layout
    (`<repo>/contracts/` holding the Hardhat project) made every locus
    unresolvable, so all 46 reports carried a "could not be read" placeholder
    and 33 were still marked ready to submit. Without it the conventional
    nestings are tried in turn. (#3455)

    Returns ``{written, excluded, excludedDetail, files, indexPath,
    affectedCodeUnread}``.
    """
    meta = report.get("meta") or {}
    findings = list(report.get("findings") or [])
    if include_informational:
        findings += list(report.get("informationals") or [])

    out_dir = Path(output_dir) / "immunefi"
    out_dir.mkdir(parents=True, exist_ok=True)

    findings.sort(key=lambda f: (
        _SEVERITY_ORDER.get(_severity(f).lower(), 9),
        _text(f.get("id") or f.get("findingId"))))

    files: list[str] = []
    written_findings: list[dict] = []
    excluded: list[dict] = []
    needs_argument: list[dict] = []
    states: dict[str, str] = {}
    roots = source_roots(Path(repo) if repo else None, scope)
    if source_root:
        roots.insert(0, Path(source_root) if Path(source_root).is_absolute()
                     else (Path(repo) / source_root if repo else Path(source_root)))
    unread = 0
    _POC_UNREAD.clear()
    # Resolve cross-references against the WHOLE finding set, not just the
    # submittable subset: a report may reference a finding that produced no
    # submission of its own, and that reference still has to say something. The
    # internal report keeps every id; only these files lose them. (#3466)
    aliases = build_alias_map(
        list(report.get("findings") or []) + list(report.get("informationals") or []))
    taken: set[str] = set()
    leaked: list[dict] = []
    retracted: list[dict] = []
    for finding in findings:
        fid = _text(finding.get("id") or finding.get("findingId")) or "FINDING"
        # Decided BEFORE readiness, so a report that cites code it cannot show
        # is not marked ready to submit. The embed runs later, during render.
        # (#3455)
        readable = affected_code_readable(finding, roots)
        if not readable:
            unread += 1
        state, blockers, caveats = submission_readiness(
            finding, affected_code_readable=readable)
        if state == "blocked":
            excluded.append({"id": fid, "reasons": blockers})
            continue
        # The filename carries the tier id; the BODY still does not. A judge
        # reads the body in isolation with no findings table, so `H-01` there is
        # a dangling reference (#3466) -- but the filename never reaches them,
        # because a submission is filed by pasting the body. On the operator's
        # disk the id is what makes the queue workable: severity-ordered `ls`,
        # a working `H-*.md` glob, and a direct hop from report.md's "H-04".
        # (#3494)
        name = submission_filename(fid, _text(finding.get("title")), taken)
        body = immunefi_report(
            finding, meta=meta, repo=repo, roots=roots, aliases=aliases)
        # The gate. The scrub above runs over assembled text, so anything that
        # survives is a pattern this module does not know about yet -- reported
        # rather than shipped silently, because everywhere else in the pipeline
        # these ids are correct and the leak WILL come back. (#3466)
        survivors = scan_internal_ids(body, tier_ids=True)
        if survivors:
            leaked.append({"id": fid, "file": name, "ids": survivors})
        # A claim this finding has retracted, still being asserted by its own
        # PoC. Reported rather than rewritten: the repair is usually to re-run
        # the PoC against the corrected model, and relabelling it silently would
        # hide the contradiction. It renders directly beneath prose saying the
        # claim is retracted, and reads as machine-verified fact. (#3496)
        for hit in poc_retracted_wording(finding, Path(repo) if repo else None):
            retracted.append({"id": fid, "file": name, **hit})
        (out_dir / name).write_text(body)
        files.append(name)
        written_findings.append(finding)
        states[fid] = state
        if caveats:
            needs_argument.append({"id": fid, "caveats": caveats})

    # Remove reports this run did not write. A finding's filename embeds its
    # report id and title slug, both of which move: a severity re-grade renames
    # H-01 to M-09, and the H-01 file stayed behind. The directory then held the
    # same finding twice under two ids and two contradictory severities, and
    # nothing said which was current — a re-run has to be able to *retract*, not
    # only add. Only this producer's own .md output is considered, never the
    # index or anything else in the directory. (#3274)
    stale = sorted(
        p.name for p in out_dir.glob("*.md")
        if p.name != "README.md" and p.name not in set(files)
    )
    for name in stale:
        (out_dir / name).unlink()

    ready = [f for f in written_findings
             if states.get(_text(f.get("id") or f.get("findingId"))) == "ready"]
    index = ["# Per-finding bug reports (Immunefi format)\n",
             f"**{len(ready)} ready to submit.** {len(needs_argument)} need an "
             f"argument first; {len(excluded)} produced no report.\n",
             "A report is only written when the finding ships a runnable PoC and "
             "is in scope. *Ready* additionally means no threat-model caveat: a "
             "finding whose attacker must already hold a privileged role, or "
             "which rests on a precondition the audit could not verify, is "
             "written but marked **needs argument**, because a triager will "
             "otherwise close it as admin abuse or as unsubstantiated.\n",
             "| Finding | Severity | State | Report |",
             "|---|---|---|---|"]
    for finding, path in zip(written_findings, files, strict=True):
        fid = _text(finding.get("id") or finding.get("findingId")) or "FINDING"
        st = states.get(fid, "ready")
        index.append(
            f"| {fid} | {_severity(finding)} | "
            f"{'READY' if st == 'ready' else 'needs argument'} | [{path}]({path}) |")

    if needs_argument:
        index.append("\n## What must be argued before sending\n")
        for n in needs_argument:
            index.append(f"**{n['id']}**\n")
            for c in n["caveats"]:
                index.append(f"- {c}")
            index.append("")

    if excluded:
        index.append("\n## Findings with no submission\n")
        index.append("| Finding | Why no report |")
        index.append("|---|---|")
        for e in excluded:
            index.append(f"| {e['id']} | {'; '.join(e['reasons'])} |")

    index_path = out_dir / "README.md"
    # The index IS a consolidated table, so the tier labels stay -- that is the
    # column they index. The internal namespaces still go, because the caveat
    # and exclusion prose is generated upstream and quotes them freely. (#3466)
    index_path.write_text(
        scrub_submission("\n".join(index), aliases, tier_ids=False) + "\n")

    return {
        "written": len(files),
        "ready": len(ready),
        "needsArgument": len(needs_argument),
        "needsArgumentDetail": needs_argument,
        "excluded": len(excluded),
        "excludedDetail": excluded,
        "files": [f"immunefi/{f}" for f in files],
        # Retractions are reported, not silent: a reader comparing two runs can
        # see which reports were withdrawn rather than inferring it. (#3274)
        "removedStale": stale,
        # Counted, so a run where every report cites code it cannot show says
        # so in the artefact rather than only inside 46 identical
        # placeholders. (#3455)
        "affectedCodeUnread": unread,
        # The PoC-side counterpart. (#3619)
        "pocFilesUnread": sorted(set(_POC_UNREAD)),
        "sourceRootsTried": [str(r) for r in roots[:6]],
        # The id-leak gate's verdict. Empty is the expected state; a non-empty
        # list names the file and the surviving ids, and sets `degraded`, so the
        # phase says loudly that it shipped the pipeline's own bookkeeping into
        # a judge-facing document rather than leaving it to be noticed. (#3466)
        "internalIdLeaks": leaked,
        # PoC prose still asserting a claim its finding has retracted. Reported
        # rather than rewritten: a stale assertion label usually means the PoC
        # needs re-running against the corrected model, and relabelling it here
        # would hide the contradiction. It is the more dangerous of the two
        # leaks, because it renders as machine-verified fact. (#3496)
        "retractedWording": retracted,
        "degraded": bool(leaked or retracted),
        "coverageLimitation": "; ".join(filter(None, [
            (
                f"{len(leaked)} report(s) still carry internal finding ids "
                f"after the submission scrub. Read internalIdLeaks, then "
                f"remove the ids by hand before sending"
            ) if leaked else "",
            (
                f"{len(retracted)} PoC line(s) still state a claim the finding "
                f"has retracted, and they render beneath prose that supersedes "
                f"them. Read retractedWording; the fix is to re-run the PoC "
                f"against the corrected model, not to relabel it"
            ) if retracted else "",
        ])),
        "indexPath": str(index_path),
    }
