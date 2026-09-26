"""Calibrated per-finding confidence that propagates and compounds (#1301).

Historically confidence was computed once in 7A from broken signals
(``bool(poc)`` always True #1179; ``impactQuantified`` fires on any digit
#1190; test-results ignored #1263) and never reflected the evidence
accumulated across earlier phases. This module replaces that coincidence with
a *model*: a per-finding confidence that propagates and compounds across three
independent evidence phases —

  * **detection** — how many / what kind of detectors flagged it (a lone
    static regex hit is weak; a human auditor or several corroborating
    detectors is stronger). From p3 triage / p4 review.
  * **validation** — did dynamic analysis actually reproduce it? A p5
    violation tagged with the finding id, a real PoC (file/command), or a
    ``dynamicallyConfirmed`` flag are *objective* corroboration — not
    ``bool(poc)``, which is always True. A finding p5 *ran against but could
    not reproduce* earns weak (negative) validation, the intended fix vs the
    old always-true signal.
  * **economic** — is the attack profitable / viable per p6 economics?

The three sub-scores compose into a calibrated ``[0, 1]`` value via a
weighted **geometric** mean (a bounded product — a weak phase drags the whole
finding down, the way compounding evidence should) over the phases that were
actually *observed*. Phases with no evidence degrade gracefully: they are
dropped from the mean rather than scored as zero, so a finding is never
punished merely because a phase did not run. Independent phases that
*strongly* confirm a finding earn a small corroboration bonus on top — the
core thesis of #1301, that detector **and** fuzzer **and** economics together
should beat any one of them alone.

An auditor override always wins.

All weights and cut-offs below are documented, tunable defaults.
"""

from __future__ import annotations

import math

from audit_core.models import CalibratedConfidence

# ── Tunable weights (documented defaults) ────────────────────────────────
# Relative weight of each evidence phase in the compounded confidence. They
# need not sum to 1 (the geometric mean re-normalises over observed phases);
# the ratio is what matters. Detection and validation dominate; economics
# refines.
DETECTION_WEIGHT = 0.40
VALIDATION_WEIGHT = 0.40
ECONOMIC_WEIGHT = 0.20
#: Weight of the typed-model "is this a real, exploitable bug?" Noul (Jev,
#: #3808). PROVISIONAL: it ships at 0 until the Tier 1 bugbench run (3.8, 7.2,
#: 7.1, 7.10, 7.14) measures it, because the band this moves drives the
#: low-confidence cap, the C4/CodeHawks QA demotion, the Sherlock invalid
#: verdict and the Cantina likelihood axis on every platform. While it is 0 the
#: term is treated as unobserved: it enters neither the mean nor the
#: strong-phase count, exactly like a phase that did not run. Set it from the
#: measurement, not by hand (docs/jev-integration.md §2.7).
JEV_WEIGHT = 0.0

# A phase counts as an *independent strong corroboration* at/above this score.
STRONG_THRESHOLD = 0.70
# Bonus per strong phase beyond the first — compounding independent evidence.
CORROBORATION_BONUS = 0.06
MAX_CORROBORATION_BONUS = 0.18

# Band cut-offs on the calibrated [0, 1] value.
HIGH_BAND = 0.66
MEDIUM_BAND = 0.40

# ── Detection sub-score building blocks ──────────────────────────────────
_DETECTION_BASE_MANUAL = 0.55   # a human auditor flagged it (p4 manual review)
_DETECTION_BASE_STATIC = 0.35   # a single static detector (p3 triage) — weak alone
_DETECTION_BASE_UNKNOWN = 0.40  # origin not recorded
_DETECTION_PER_EXTRA_DETECTOR = 0.10
_DETECTION_MAX_EXTRA = 3
_DETECTION_CAP = 0.95

# ── Validation sub-score building blocks ─────────────────────────────────
_VALIDATION_REPRODUCED = 1.00   # p5 reproduced the exploit / dynamicallyConfirmed
_VALIDATION_POC = 0.80          # a real PoC (file/command) exists
_VALIDATION_UNREPRODUCED = 0.20  # p5 ran but could not reproduce, and no PoC

# ── Economic sub-score building blocks ───────────────────────────────────
_ECONOMIC_PROFITABLE = 0.90
_ECONOMIC_UNPROFITABLE = 0.25

# Representative value for a band-string override (auditor set "high" not 0.85).
_BAND_VALUE = {"high": 0.85, "medium": 0.50, "low": 0.25}

_TRUE_TOKENS = frozenset({"true", "yes", "y", "profitable", "viable", "likely", "1"})
_FALSE_TOKENS = frozenset({"false", "no", "n", "unprofitable", "unviable", "0"})


def _truthy(value: object) -> bool | None:
    """Coerce a bool / str economic-or-flag verdict to True / False / unknown."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        tok = value.strip().lower()
        if tok in _TRUE_TOKENS:
            return True
        if tok in _FALSE_TOKENS:
            return False
    return None


def _has_real_poc(finding: dict) -> bool:
    """True only if the finding carries an actual PoC (not an empty PoCInfo).

    ``ValidatedFinding.poc`` serialises to ``{"file": "", "command": "", ...}``
    even when empty, so ``bool(poc)`` is always True — check the contents.
    """
    poc = finding.get("poc")
    if isinstance(poc, dict):
        # An unimplemented scaffold is not a PoC. It used to satisfy this by
        # having a `file`, so a finding that had never been demonstrated scored
        # the PoC signal and reached the report claiming one. (#3487)
        if poc.get("scaffold"):
            return False
        return bool(poc.get("file") or poc.get("command"))
    return bool(poc)


# Bare phase designators mapped to a detection origin. The keyword match in
# ``_origin`` only ever recognised prose forms ("p4", "manual", "triage"), but
# the vocabulary the pipeline actually writes into ``sourcePhase`` for a
# review-derived finding is "4C" / "4.x" / "4S" / "4.1" (automated_exploit_prep
# → ValidatedFinding → p7), and "3" / "3.x" for triage — none of which contain
# those words. So every real p4 finding fell through to the ``unknown`` prior
# (0.40) and ``_DETECTION_BASE_MANUAL`` (0.55) was unreachable in production,
# with the rationale reading "unknown" for a human-confirmed bug. (#2375)
_PHASE_NUMBER_ORIGIN = {"3": "static", "4": "manual"}


def _phase_number(value: object) -> str:
    """Leading phase number of a designator like ``4C`` / ``4.x`` / ``p3_triage``."""
    tok = str(value or "").strip().lower().lstrip("p")
    digits = ""
    for ch in tok:
        if not ch.isdigit():
            break
        digits += ch
    return digits


def _origin(finding: dict) -> str:
    """Classify detection origin as ``manual`` | ``static`` | ``unknown``."""
    src = " ".join(
        str(finding.get(k) or "")
        for k in ("sourcePhase", "detectionKind", "source", "origin")
    ).lower()
    if "manual" in src or "p4" in src or "review" in src:
        return "manual"
    if "static" in src or "p3" in src or "triage" in src or "detector" in src:
        return "static"
    # Fall back to the bare phase designator. Only phases 3 and 4 map: a p5
    # violation ("5.x") stays ``unknown`` on purpose — neither a static
    # detector nor a human eyeball found it, and its dynamic evidence is
    # already scored by the validation phase, so guessing a detection prior
    # here would double-count it. (#2375)
    return _PHASE_NUMBER_ORIGIN.get(
        _phase_number(finding.get("sourcePhase")), "unknown",
    )


def _detector_count(finding: dict) -> int:
    """How many independent detectors flagged the finding (>= 1)."""
    best = 1
    for key in ("detectors", "detectedBy", "corroboratingDetectors"):
        val = finding.get(key)
        if isinstance(val, (list, tuple, set)):
            best = max(best, len(val))
    for key in ("uniqueDetectors", "numDetectors", "confidenceSignals", "detectorCount"):
        val = finding.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            best = max(best, val)
    return best


def _detection_score(finding: dict) -> float:
    """Detection sub-score in [0, 1]. Always observed (the finding exists)."""
    origin = _origin(finding)
    base = {
        "manual": _DETECTION_BASE_MANUAL,
        "static": _DETECTION_BASE_STATIC,
    }.get(origin, _DETECTION_BASE_UNKNOWN)
    extra = min(max(_detector_count(finding) - 1, 0), _DETECTION_MAX_EXTRA)
    return min(base + extra * _DETECTION_PER_EXTRA_DETECTOR, _DETECTION_CAP)


def _validation_score(
    finding: dict, *, reproduced: bool, p5_ran: bool,
) -> tuple[float, bool]:
    """Validation sub-score and whether the phase was *observed*.

    Returns ``(score, observed)``. Observed=False means p5 never ran and no
    PoC exists → the phase is dropped from the mean (graceful degrade) rather
    than scored as a failure.
    """
    if reproduced or _truthy(finding.get("dynamicallyConfirmed")) is True:
        return _VALIDATION_REPRODUCED, True
    if _has_real_poc(finding):
        return _VALIDATION_POC, True
    if p5_ran:
        # Dynamic analysis executed but could not reproduce this finding and it
        # carries no PoC: a lone detector hit that validation failed to confirm.
        return _VALIDATION_UNREPRODUCED, True
    return 0.0, False


def _economic_score(finding: dict) -> tuple[float, bool]:
    """Economic sub-score and whether the phase was *observed*."""
    econ = finding.get("economics")
    verdict: bool | None = None
    assessed = False
    if isinstance(econ, dict):
        if "profitable" in econ:
            verdict = _truthy(econ.get("profitable"))
        # `determined` is the authority when the block carries it: it exists
        # precisely to say whether the booleans hold a verdict (#3439).
        #
        # The heuristic below inferred "assessed" from any adjacent content —
        # including `notes`. But `_build_economics` writes a note saying
        # "profitability is undetermined ... these are defaults and not a
        # verdict" on exactly the runs where nothing was measured, so the
        # sentence disclaiming the verdict was the thing that made it count as
        # one. Every finding then scored `economic = 0.25` ("assessed and
        # unprofitable"), which is a constant across the run rather than a
        # signal: it cannot discriminate, so it only subtracts. On the reported
        # run all 47 findings were capped at `medium`, including one whose PoC
        # measured +1833 bps ROI in a single bundle. (#3492)
        if "determined" in econ:
            assessed = bool(econ.get("determined"))
        else:
            # A bare ``{"profitable": False}`` is NOT treated as assessed: the
            # ``FindingEconomics`` dataclass defaults ``profitable`` to False,
            # so every finding whose economics phase never ran still serialises
            # that key — a real "not profitable" verdict always carries
            # capitalRequired / notes / repeatable alongside it (see
            # test_empty_economics_is_unobserved).
            assessed = bool(
                econ.get("profitable")
                or econ.get("capitalRequired")
                or econ.get("notes")
                or econ.get("repeatable")
            )
        # A destruction outcome has zero attacker profit BY CONSTRUCTION -- a
        # permanent freeze of 100% of TVL is legitimately High on impact and
        # `profitable: false` is literally true of it. Scoring that as
        # "assessed and unprofitable" penalises the finding for the shape of
        # its impact, so profit is simply not the right axis and the term is
        # dropped. (#3492)
        if str(econ.get("outcome") or "").strip().lower() == "destruction":
            return 0.0, False
    top = finding.get("profitable")
    if top is not None:
        top_verdict = _truthy(top)
        if top_verdict is not None:
            verdict = top_verdict
            assessed = True

    if verdict is True:
        return _ECONOMIC_PROFITABLE, True
    if verdict is False and assessed:
        return _ECONOMIC_UNPROFITABLE, True
    return 0.0, False


def band_for(value: float) -> str:
    """Map a calibrated [0, 1] value to a high | medium | low band."""
    if value >= HIGH_BAND:
        return "high"
    if value >= MEDIUM_BAND:
        return "medium"
    return "low"


def _read_override(
    finding: dict, override: float | str | None,
) -> float | None:
    """Resolve an auditor override to a [0, 1] value, or None."""
    candidate: float | str | None = override
    if candidate is None:
        for key in ("confidenceOverride", "auditorConfidence"):
            if finding.get(key) not in (None, ""):
                candidate = finding.get(key)
                break
    if candidate is None:
        return None
    if isinstance(candidate, str):
        val = _BAND_VALUE.get(candidate.strip().lower())
        return val
    if isinstance(candidate, (int, float)) and not isinstance(candidate, bool):
        return max(0.0, min(1.0, float(candidate)))
    return None


def compute_confidence(
    finding: dict,
    *,
    reproduced: bool = False,
    p5_ran: bool = False,
    override: float | str | None = None,
    jev_p: float | None = None,
) -> CalibratedConfidence:
    """Calibrated confidence for one finding, compounding across phases.

    ``reproduced`` — the finding id appears in p5 test-results (a violation /
    failing run tagged with it). ``p5_ran`` — dynamic analysis actually
    executed (``test-results.json`` present and not degraded), which is what
    lets an *unreproduced* finding score weak validation rather than being
    treated as "phase absent". ``override`` — an explicit auditor value (a
    float in [0, 1] or a band string) that wins outright; when omitted it is
    read off the finding's ``confidenceOverride`` / ``auditorConfidence``.

    Degrades gracefully: a missing phase is dropped from the mean, never
    scored as zero, so the model uses whatever evidence is available.

    ``jev_p`` — P(real, exploitable bug) from the typed model, over the finding
    text and its function body. It is one more observed phase, weighted
    :data:`JEV_WEIGHT`, and it joins the strong-phase count like the others.
    Absent (no key, no answer) it is dropped exactly as an unrun phase is, so
    the value and the rationale are what they were without it. The question
    must not restate detection (which detector fired, how many), or the term
    double-counts the detection phase. (#3808)
    """
    detection = _detection_score(finding)
    validation, val_obs = _validation_score(
        finding, reproduced=reproduced, p5_ran=p5_ran,
    )
    economic, econ_obs = _economic_score(finding)

    # Weighted geometric mean (bounded product) over observed phases only.
    parts: list[tuple[float, float]] = [(detection, DETECTION_WEIGHT)]
    if val_obs:
        parts.append((validation, VALIDATION_WEIGHT))
    if econ_obs:
        parts.append((economic, ECONOMIC_WEIGHT))
    jev_obs = jev_p is not None and JEV_WEIGHT > 0
    if jev_obs:
        parts.append((max(0.0, min(1.0, float(jev_p))), JEV_WEIGHT))  # type: ignore[arg-type]

    total_w = sum(w for _, w in parts)
    log_sum = sum(w * math.log(max(s, 1e-6)) for s, w in parts)
    value = math.exp(log_sum / total_w) if total_w else 0.0

    # Independent strong corroboration compounds above the mean.
    strong = sum(1 for s, _ in parts if s >= STRONG_THRESHOLD)
    bonus = min(CORROBORATION_BONUS * max(strong - 1, 0), MAX_CORROBORATION_BONUS)
    value = min(1.0, value + bonus)

    rationale: list[str] = [
        f"detection={detection:.2f} ({_origin(finding)}, "
        f"{_detector_count(finding)} detector(s))",
    ]
    if val_obs:
        rationale.append(f"validation={validation:.2f}")
    else:
        rationale.append("validation=unobserved (p5 did not run / no PoC)")
    if econ_obs:
        rationale.append(f"economic={economic:.2f}")
    else:
        rationale.append("economic=unobserved (no p6 economics)")
    # Named only when the model answered, so a run without it keeps the
    # rationale it had. (#3808)
    if jev_obs:
        rationale.append(f"jev={float(jev_p):.2f}")  # type: ignore[arg-type]
    elif jev_p is not None:
        rationale.append(
            f"jev=unobserved (answered {float(jev_p):.2f}, but JEV_WEIGHT is 0 "
            f"until bugbench measures it)")
    if bonus:
        rationale.append(f"+{bonus:.2f} corroboration ({strong} strong phases)")

    overridden = False
    ov = _read_override(finding, override)
    if ov is not None:
        value = ov
        overridden = True
        rationale.append(f"auditor override to {ov:.2f}")

    band = band_for(value)
    return CalibratedConfidence(
        value=round(value, 3),
        band=band,
        detection=round(detection, 3),
        validation=round(validation, 3) if val_obs else 0.0,
        economic=round(economic, 3) if econ_obs else 0.0,
        overridden=overridden,
        flaggedForReview=band == "low",
        rationale=rationale,
    )
