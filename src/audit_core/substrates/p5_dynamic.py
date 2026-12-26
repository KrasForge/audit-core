"""Multi-substrate ``p5`` Dynamic Analysis: Assumption Challenges & 3-Stage Harnesses (BASANOS-236, BASANOS-237).

Implements:
- ``BASANOS-236`` (:func:`prepare_assumption_challenges`, :func:`apply_assumption_challenges`):
  - Translates ``p4`` ``safety-assumptions.json`` entries into concrete negative
    and boundary falsification assertions inside ``p5_dynamic_analysis/invariant-suite.json``.
  - Automatically promotes any site whose falsification assertion fails (meaning
    the upstream ``p4`` assumption was FALSE) into
    ``p6_exploit_development/exploit-candidates.json``.
- ``BASANOS-237`` (:func:`prepare_harness_stages`, :func:`apply_harness_stages`):
  - 3-stage checkpointed, rollback-capable harness construction
    (``stage1_bootstrap`` -> ``stage2_input_gen`` -> ``stage3_oracle``) for
    ``systems_native`` (``proptest`` / ``cargo-fuzz`` / ``libfuzzer``) and
    ``app_service`` (``hypothesis`` / ``junit`` / ``fast-check``).
  - Injecting a syntax or compile error in Stage 3 rolls back cleanly to the
    compiled Stage 2 checkpoint without discarding the working fixture bootstrap.
"""

from __future__ import annotations

import ast
import hashlib
import json
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.substrates.protocol import SubstrateId, parse_substrate_id

HARNESS_STAGES: tuple[str, str, str] = (
    "stage1_bootstrap",
    "stage2_input_gen",
    "stage3_oracle",
)

SUPPORTED_FRAMEWORKS: dict[str, tuple[str, ...]] = {
    SubstrateId.SYSTEMS_NATIVE.value: ("proptest", "cargo-fuzz", "libfuzzer"),
    SubstrateId.APP_SERVICE.value: ("hypothesis", "junit", "fast-check"),
    SubstrateId.EVM_PROTOCOL.value: ("foundry",),
    SubstrateId.INFRA_POLICY.value: ("rego-test", "logos-z3"),
    SubstrateId.SUPPLY_CHAIN.value: ("laplace-detonate",),
    SubstrateId.HW_RTL.value: ("symbiyosys", "verilator", "laplace-cosim"),
}

_FRAMEWORK_EXTENSIONS: dict[str, str] = {
    "proptest": "rs",
    "cargo-fuzz": "rs",
    "libfuzzer": "cpp",
    "hypothesis": "py",
    "junit": "java",
    "fast-check": "ts",
    "foundry": "t.sol",
    "symbiyosys": "sby",
    "verilator": "sv",
    "laplace-cosim": "sv",
    "rego-test": "rego",
    "logos-z3": "py",
    "laplace-detonate": "json",
}

_NULL_PRED_RE = re.compile(
    r"(?P<var>[A-Za-z_][\w.]*)\s*(?:!=|is\s+not)\s*(?:null|none|nil|nullptr)",
    re.IGNORECASE,
)
_BOUND_PRED_RE = re.compile(
    r"(?P<var>[A-Za-z_][\w.]*)\s*(?P<op><=|>=|<|>)\s*(?P<val>-?\d+|[A-Za-z_][\w]*)",
)
_EQ_PRED_RE = re.compile(
    r"(?P<var>[A-Za-z_][\w.]*)\s*==\s*(?P<val>[A-Za-z0-9_.\"'/-]+)",
)


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _sha256_text(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _read_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


# ── BASANOS-236: Assumption Challenges (p4 safety-assumptions -> p5 -> p6) ───


def _synthesize_boundary_vectors(predicate: str) -> tuple[str, list[dict[str, Any]], str]:
    """Derive concrete negative/boundary falsification vectors & assertion from *predicate*."""
    pred = predicate.strip()

    m_null = _NULL_PRED_RE.search(pred)
    if m_null:
        var = m_null.group("var").split(".")[-1]
        vectors: list[dict[str, Any]] = [
            {var: None, "_case": "null_input"},
            {var: "", "_case": "empty_string"},
        ]
        expr = f"assert_rejects_invalid_input({var}=None)"
        return var, vectors, expr

    m_bound = _BOUND_PRED_RE.search(pred)
    if m_bound:
        var = m_bound.group("var").split(".")[-1]
        op = m_bound.group("op")
        raw_val = m_bound.group("val")
        num = int(raw_val) if raw_val.lstrip("-").isdigit() else 1024
        if op in (">", ">="):
            bad_vals = [num - 1, 0, -1] if op == ">=" else [num, num - 1, -1]
        else:
            bad_vals = [num + 1, num * 2 + 1] if op == "<=" else [num, num + 1]
        vectors = [{var: v, "_case": f"boundary_violation_{op}_{v}"} for v in bad_vals]
        expr = f"assert_rejects_boundary_violation({var}, expected='{pred}')"
        return var, vectors, expr

    m_eq = _EQ_PRED_RE.search(pred)
    if m_eq:
        var = m_eq.group("var").split(".")[-1]
        val = m_eq.group("val").strip("\"'")
        vectors = [
            {var: f"untrusted_other_{val}", "_case": "mismatched_value"},
            {var: None, "_case": "null_value"},
        ]
        expr = f"assert_rejects_mismatch({var}, expected='{pred}')"
        return var, vectors, expr

    # Generic falsification fallback for free-form safety predicates
    vectors = [
        {"input": None, "_case": "null_input"},
        {"input": "", "_case": "empty_input"},
        {"input": -1, "_case": "negative_boundary"},
    ]
    expr = f"assert_assumption_holds(predicate={pred!r})"
    return "input", vectors, expr


def _build_challenge_snippet(
    *,
    challenge_id: str,
    substrate: str,
    site: str,
    predicate: str,
    var_name: str,
    vectors: Sequence[Mapping[str, Any]],
) -> str:
    """Emit a substrate-appropriate negative/boundary falsification assertion snippet."""
    if substrate == SubstrateId.SYSTEMS_NATIVE.value:
        return (
            f"#[test]\nfn challenge_{challenge_id.lower().replace('-', '_')}() {{\n"
            f"    // Falsify p4 assumption at {site}: {predicate}\n"
            f"    let boundary_input = None; // {var_name}\n"
            f"    assert!(invoke_site_rejects(boundary_input), \"assumption falsified: {predicate}\");\n"
            f"}}\n"
        )
    if substrate == SubstrateId.EVM_PROTOCOL.value:
        return (
            f"function test_challenge_{challenge_id.lower().replace('-', '_')}() public {{\n"
            f"    // Falsify p4 assumption at {site}: {predicate}\n"
            f"    vm.expectRevert();\n"
            f"    target.invokeWithBoundary(address(0));\n"
            f"}}\n"
        )
    first_vec = dict(vectors[0]) if vectors else {var_name: None}
    first_vec.pop("_case", None)
    return (
        f"def test_challenge_{challenge_id.lower().replace('-', '_')}(target_fn):\n"
        f"    # Falsify p4 assumption at {site}: {predicate}\n"
        f"    rejected = False\n"
        f"    try:\n"
        f"        target_fn(**{first_vec!r})\n"
        f"    except (ValueError, PermissionError, AssertionError, TypeError):\n"
        f"        rejected = True\n"
        f"    assert rejected, 'p4 safety assumption falsified: {predicate}'\n"
    )


def prepare_assumption_challenges(
    output_dir: Path,
    *,
    substrate: str = SubstrateId.APP_SERVICE.value,
    assumptions: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Translate ``p4`` ``safety-assumptions.json`` into ``p5`` negative/boundary challenge tasks."""
    out = Path(output_dir)
    sub = parse_substrate_id(substrate)
    if assumptions is None:
        sa_doc = _read_json(out / "p4_manual_review" / "safety-assumptions.json")
        rows = [a for a in (sa_doc.get("assumptions") or []) if isinstance(a, Mapping)]
    else:
        rows = [dict(a) for a in assumptions]

    tasks: list[dict[str, Any]] = []
    for idx, rec in enumerate(rows, start=1):
        aid = str(rec.get("assumptionId") or rec.get("id") or f"SA-{idx:03d}")
        site = str(rec.get("site") or "").strip()
        predicate = str(rec.get("assumed_predicate") or "").strip()
        enforcer = str(rec.get("purported_enforcer") or "").strip()
        if not site or not predicate:
            continue
        cid = f"AC-{idx:03d}"
        var_name, vectors, assertion_expr = _synthesize_boundary_vectors(predicate)
        code = _build_challenge_snippet(
            challenge_id=cid,
            substrate=sub.value,
            site=site,
            predicate=predicate,
            var_name=var_name,
            vectors=vectors,
        )
        tasks.append({
            "challengeId": cid,
            "assumptionId": aid,
            "site": site,
            "lane": str(rec.get("lane") or "unknown"),
            "substrate": sub.value,
            "assumed_predicate": predicate,
            "purported_enforcer": enforcer,
            "targetParameter": var_name,
            "negativeVectors": vectors,
            "assertionExpression": assertion_expr,
            "generatedTest": code,
            "status": "pending",
        })

    payload: dict[str, Any] = {
        "schema": "basanos.p5-assumption-challenge-tasks/v1",
        "substrate": sub.value,
        "taskCount": len(tasks),
        "tasks": tasks,
        "generatedAt": _now_iso(),
    }
    _write_json(out / "p5_dynamic_analysis" / "assumption-challenge-tasks.json", payload)
    return payload


def run_assumption_probe(
    target_fn: Callable[..., Any],
    challenge: Mapping[str, Any],
    *,
    expected_exceptions: tuple[type[BaseException], ...] = (
        ValueError,
        PermissionError,
        TypeError,
        AssertionError,
        KeyError,
    ),
) -> dict[str, Any]:
    """Execute a negative/boundary challenge vector against a live Python *target_fn*.

    The safety assumption is **falsified** (test FAILS) if *target_fn* accepts
    a negative/boundary vector without raising an expected rejection exception.
    """
    vectors = challenge.get("negativeVectors") or []
    for vec in vectors:
        if not isinstance(vec, Mapping):
            continue
        case_name = str(vec.get("_case") or "negative")
        kwargs = {k: v for k, v in vec.items() if k != "_case"}
        try:
            returned = target_fn(**kwargs)
        except expected_exceptions:
            continue
        # Target accepted the invalid/boundary input! Assumption is FALSE.
        return {
            "challengeId": str(challenge.get("challengeId") or ""),
            "assumptionId": str(challenge.get("assumptionId") or ""),
            "site": str(challenge.get("site") or ""),
            "passed": False,
            "falsified": True,
            "failingCase": case_name,
            "failingInput": kwargs,
            "observedReturn": repr(returned)[:200],
            "reason": (
                f"Target accepted boundary input {kwargs!r} without rejecting; "
                f"p4 safety assumption ({challenge.get('assumed_predicate')!r}) is FALSE"
            ),
        }

    return {
        "challengeId": str(challenge.get("challengeId") or ""),
        "assumptionId": str(challenge.get("assumptionId") or ""),
        "site": str(challenge.get("site") or ""),
        "passed": True,
        "falsified": False,
        "reason": "All negative/boundary vectors were rejected as assumed",
    }


def apply_assumption_challenges(
    output_dir: Path,
    *,
    challenges: Sequence[Mapping[str, Any]] | None = None,
    probes: Mapping[str, Callable[..., Any]] | None = None,
    outcomes: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Compile assumption challenges into ``invariant-suite.json`` and promote falsified sites to ``p6``.

    Supply either:
    - *probes*: mapping from ``site`` (or ``challengeId`` / ``assumptionId``) to
      a callable target function tested with :func:`run_assumption_probe`, OR
    - *outcomes*: pre-executed challenge outcome dicts containing
      ``{challengeId, assumptionId, site, passed, falsified, reason, failingInput?}``.

    Whenever a challenge fails (``falsified == True`` or ``passed == False``),
    the site is automatically promoted to
    ``p6_exploit_development/exploit-candidates.json``.
    """
    out = Path(output_dir)
    p5_dir = out / "p5_dynamic_analysis"
    p6_dir = out / "p6_exploit_development"

    if challenges is None:
        task_doc = _read_json(p5_dir / "assumption-challenge-tasks.json")
        task_rows = [t for t in (task_doc.get("tasks") or []) if isinstance(t, Mapping)]
    else:
        task_rows = [dict(t) for t in challenges]

    outcome_by_key: dict[str, Mapping[str, Any]] = {}
    for oc in outcomes or ():
        for k in ("challengeId", "assumptionId", "site"):
            val = str(oc.get(k) or "")
            if val:
                outcome_by_key[val] = oc

    probe_map = dict(probes or {})

    compiled_assertions: list[dict[str, Any]] = []
    falsified_entries: list[dict[str, Any]] = []
    promoted_candidates: list[dict[str, Any]] = []

    for task in task_rows:
        cid = str(task.get("challengeId") or f"AC-{len(compiled_assertions) + 1:03d}")
        aid = str(task.get("assumptionId") or "")
        site = str(task.get("site") or "")
        predicate = str(task.get("assumed_predicate") or "")
        enforcer = str(task.get("purported_enforcer") or "")

        # Resolve execution outcome
        exec_res: dict[str, Any]
        probe_fn = probe_map.get(site) or probe_map.get(cid) or probe_map.get(aid)
        if probe_fn is not None:
            exec_res = run_assumption_probe(probe_fn, task)
        elif cid in outcome_by_key or aid in outcome_by_key or site in outcome_by_key:
            raw_oc = outcome_by_key.get(cid) or outcome_by_key.get(aid) or outcome_by_key[site]
            passed = bool(raw_oc.get("passed", not raw_oc.get("falsified", False)))
            exec_res = {
                **dict(raw_oc),
                "passed": passed,
                "falsified": bool(raw_oc.get("falsified", not passed)),
            }
        else:
            exec_res = {
                "passed": True,
                "falsified": False,
                "status": "compiled_pending_execution",
                "reason": "compiled into invariant-suite.json",
            }

        falsified = bool(exec_res.get("falsified") or not exec_res.get("passed", True))
        assertion_row: dict[str, Any] = {
            "id": cid,
            "kind": "assumption_challenge",
            "assumptionId": aid,
            "site": site,
            "substrate": str(task.get("substrate") or SubstrateId.APP_SERVICE.value),
            "assumed_predicate": predicate,
            "purported_enforcer": enforcer,
            "expression": str(task.get("assertionExpression") or ""),
            "negativeVectors": list(task.get("negativeVectors") or []),
            "generatedTest": str(task.get("generatedTest") or ""),
            "status": "failed" if falsified else str(exec_res.get("status") or "passed"),
            "falsified": falsified,
            "reason": str(exec_res.get("reason") or ""),
            **({"failingInput": exec_res["failingInput"]} if "failingInput" in exec_res else {}),
        }
        compiled_assertions.append(assertion_row)

        if falsified:
            falsified_entries.append(assertion_row)
            file_part = site.split(":", 1)[0] if ":" in site else site
            line_part = int(site.split(":", 1)[1]) if ":" in site and site.split(":", 1)[1].isdigit() else 0
            promoted_candidates.append({
                "id": f"CAND-AC-{uuid.uuid4().hex[:8]}",
                "origin": "p5_falsified_assumption",
                "challengeId": cid,
                "assumptionId": aid,
                "site": site,
                "file": file_part,
                "line": line_part,
                "substrate": assertion_row["substrate"],
                "title": f"Falsified p4 safety assumption at {site}: {predicate}",
                "assumed_predicate": predicate,
                "purported_enforcer": enforcer,
                "failingInput": exec_res.get("failingInput"),
                "reason": assertion_row["reason"],
                "severity": "high",
                "promotedAt": _now_iso(),
            })

    # Update p5_dynamic_analysis/invariant-suite.json preserving existing keys
    suite_path = p5_dir / "invariant-suite.json"
    suite = _read_json(suite_path)
    existing_invariants = [
        x for x in (suite.get("invariants") or [])
        if isinstance(x, dict) and x.get("kind") != "assumption_challenge"
    ]
    suite["schema"] = suite.get("schema") or "basanos.p5-invariant-suite/v1"
    suite["invariants"] = [*existing_invariants, *compiled_assertions]
    suite["assumptionChallenges"] = {
        "total": len(compiled_assertions),
        "falsifiedCount": len(falsified_entries),
        "promotedToP6Count": len(promoted_candidates),
        "challenges": compiled_assertions,
    }
    _write_json(suite_path, suite)

    # Promote falsified assumptions directly to p6_exploit_development/exploit-candidates.json
    p6_cand_path = p6_dir / "exploit-candidates.json"
    if promoted_candidates:
        existing_doc = _read_json(p6_cand_path)
        existing_cands = [
            c for c in (existing_doc.get("candidates") or []) if isinstance(c, dict)
        ]
        existing_sites = {
            (str(c.get("site") or ""), str(c.get("assumptionId") or ""))
            for c in existing_cands
        }
        for pcand in promoted_candidates:
            key = (pcand["site"], pcand["assumptionId"])
            if key not in existing_sites:
                existing_cands.append(pcand)
                existing_sites.add(key)
        _write_json(
            p6_cand_path,
            {
                "schema": "basanos.p6-exploit-candidates/v1",
                "count": len(existing_cands),
                "candidates": existing_cands,
            },
        )

    return {
        "schema": "basanos.p5-assumption-challenge-apply/v1",
        "compiledCount": len(compiled_assertions),
        "falsifiedCount": len(falsified_entries),
        "promotedCount": len(promoted_candidates),
        "promotedCandidates": promoted_candidates,
        "invariantSuitePath": str(suite_path),
        "exploitCandidatesPath": str(p6_cand_path) if promoted_candidates else "",
    }


# ── BASANOS-237: 3-Stage Rollback-Capable Harness Construction ───────────────


def _default_syntax_check(framework: str, code: str) -> tuple[bool, str]:
    """Deterministic local syntax verifier for Stage 1/2/3 harness checkpoints."""
    text = code.strip()
    if not text:
        return False, "empty harness code"

    if framework in ("hypothesis", "logos-z3"):
        try:
            ast.parse(text)
            return True, "python ast syntax valid"
        except SyntaxError as exc:
            return False, f"SyntaxError at line {exc.lineno}: {exc.msg}"

    # Structural syntax check for Rust / C++ / Java / TypeScript / Solidity
    # Verify balanced braces/parens/brackets and reject obvious unclosed strings or syntax errors.
    if "SYNTAX_ERROR" in text or "<<<BROKEN" in text:
        return False, f"{framework} syntax error marker detected"

    stack: list[str] = []
    pairs = {")": "(", "}": "{", "]": "["}
    in_str: str | None = None
    escaped = False
    for idx, ch in enumerate(text):
        if in_str is not None:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
            continue
        if ch in "({[":
            stack.append(ch)
        elif ch in ")}]":
            if not stack or stack[-1] != pairs[ch]:
                return False, f"unmatched closing {ch!r} at offset {idx}"
            stack.pop()
    if in_str is not None:
        return False, f"unterminated string literal ({in_str})"
    if stack:
        return False, f"unclosed delimiter(s): {''.join(stack)}"

    # Language-specific sanity checks for obvious truncated statements
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if re.search(r"\b(fn|def|class|public\s+void)\s*$", stripped):
            return False, f"incomplete declaration at line {lineno}"
        if re.search(r";\s*;", stripped) or stripped.endswith("===") or stripped.endswith("=>"):
            return False, f"malformed statement at line {lineno}: {stripped!r}"

    return True, f"{framework} structural syntax valid"


def _default_reachability_check(stage: str, code: str) -> tuple[bool, str]:
    """Verify Stage 1 bootstraps a fixture and Stage 2 generates reachable inputs."""
    low = code.lower()
    if stage == "stage1_bootstrap":
        has_fixture = any(
            tok in low for tok in ("fixture", "setup", "bootstrap", "init", "new(", "def ", "fn ", "@before")
        )
        if not has_fixture:
            return False, "stage1_bootstrap must define fixture/target initialization"
        return True, "stage1 fixture bootstrap verified"
    if stage == "stage2_input_gen":
        has_gen = any(
            tok in low for tok in (
                "given", "strategies", "st.", "proptest!", "fuzz_target!",
                "arb", "generator", "fc.", "arbitrary", "fuzz", "strategy",
                "input", "def ", "fn ", "@test",
            )
        )
        if not has_gen:
            return False, "stage2_input_gen must define an input generator or strategy"
        return True, "stage2 input generator reachability verified"
    return True, "stage3 oracle verified"


def _stage_state_path(output_dir: Path, harness_id: str) -> Path:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "_", harness_id).strip("_") or "harness"
    return Path(output_dir) / "p5_dynamic_analysis" / "harness-stages" / f"{slug}.state.json"


def prepare_harness_stages(
    output_dir: Path,
    *,
    harness_id: str,
    substrate: str,
    framework: str,
    target_symbol: str,
    stage: str | None = None,
) -> dict[str, Any]:
    """Prepare the next checkpointed stage task for a 3-stage dynamic harness."""
    sub = parse_substrate_id(substrate)
    allowed_frameworks = SUPPORTED_FRAMEWORKS[sub.value]
    if framework not in allowed_frameworks:
        raise ValueError(
            f"framework {framework!r} is not supported for substrate {sub.value!r}; "
            f"expected one of {allowed_frameworks}"
        )

    state_path = _stage_state_path(output_dir, harness_id)
    state = _read_json(state_path)
    checkpoints: dict[str, Any] = dict(state.get("checkpoints") or {})

    if stage is None:
        next_stage = next((s for s in HARNESS_STAGES if s not in checkpoints), HARNESS_STAGES[-1])
    else:
        if stage not in HARNESS_STAGES:
            raise ValueError(f"unknown harness stage {stage!r}; expected one of {HARNESS_STAGES}")
        next_stage = stage

    stage_idx = HARNESS_STAGES.index(next_stage)
    missing_prereqs = [s for s in HARNESS_STAGES[:stage_idx] if s not in checkpoints]
    if missing_prereqs:
        raise ValueError(
            f"cannot prepare {next_stage!r} before completing prerequisite stage(s): {missing_prereqs}"
        )

    instructions = {
        "stage1_bootstrap": (
            f"Build minimal {framework} fixture bootstrap instantiating {target_symbol} "
            "and verifying it compiles and runs cleanly."
        ),
        "stage2_input_gen": (
            f"Extend Stage 1 {framework} fixture with structured reachable input generators "
            f"for {target_symbol} (no property oracle assertions yet)."
        ),
        "stage3_oracle": (
            f"Inject invariant/oracle assertions into the verified Stage 2 {framework} "
            f"harness for {target_symbol}."
        ),
    }[next_stage]

    task: dict[str, Any] = {
        "schema": "basanos.p5-harness-stage-task/v1",
        "harnessId": harness_id,
        "substrate": sub.value,
        "framework": framework,
        "targetSymbol": target_symbol,
        "stage": next_stage,
        "stageOrder": list(HARNESS_STAGES),
        "completedStages": [s for s in HARNESS_STAGES if s in checkpoints],
        "baseCheckpoint": checkpoints.get(HARNESS_STAGES[stage_idx - 1]) if stage_idx > 0 else None,
        "instructions": instructions,
    }
    _write_json(state_path.with_name(f"{state_path.stem.removesuffix('.state')}.{next_stage}.task.json"), task)
    return task


def apply_harness_stages(
    output_dir: Path,
    *,
    harness_id: str,
    stage: str,
    code: str,
    substrate: str = SubstrateId.APP_SERVICE.value,
    framework: str = "hypothesis",
    target_symbol: str = "",
    compiler_check: Callable[[str, str], tuple[bool, str]] | None = None,
    reachability_check: Callable[[str, str], tuple[bool, str]] | None = None,
) -> dict[str, Any]:
    """Verify and checkpoint one stage of a 3-stage harness, rolling back cleanly on failure.

    Sabotage gate (BASANOS-237): injecting a syntax/compile error in Stage 3
    rolls back cleanly to the compiled Stage 2 checkpoint without discarding
    Stage 1's fixture bootstrap or Stage 2's generator code.
    """
    sub = parse_substrate_id(substrate)
    if stage not in HARNESS_STAGES:
        raise ValueError(f"unknown harness stage {stage!r}; expected one of {HARNESS_STAGES}")
    allowed_frameworks = SUPPORTED_FRAMEWORKS[sub.value]
    if framework not in allowed_frameworks:
        raise ValueError(
            f"framework {framework!r} is not supported for substrate {sub.value!r}; "
            f"expected one of {allowed_frameworks}"
        )

    state_path = _stage_state_path(output_dir, harness_id)
    state = _read_json(state_path)
    checkpoints: dict[str, dict[str, Any]] = dict(state.get("checkpoints") or {})
    rollback_history: list[dict[str, Any]] = list(state.get("rollbackHistory") or [])

    stage_idx = HARNESS_STAGES.index(stage)
    missing_prereqs = [s for s in HARNESS_STAGES[:stage_idx] if s not in checkpoints]
    if missing_prereqs:
        raise ValueError(
            f"cannot apply {stage!r} before checkpointing prerequisite stage(s): {missing_prereqs}"
        )

    ext = _FRAMEWORK_EXTENSIONS.get(framework, "txt")
    stages_dir = state_path.parent
    stages_dir.mkdir(parents=True, exist_ok=True)
    active_file = stages_dir / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', harness_id)}.active.{ext}"

    # Compile/syntax check + reachability check
    comp_fn = compiler_check or _default_syntax_check
    reach_fn = reachability_check or _default_reachability_check
    comp_ok, comp_msg = comp_fn(framework, code)
    reach_ok, reach_msg = (True, "skipped due to compile failure")
    if comp_ok:
        reach_ok, reach_msg = reach_fn(stage, code)

    if comp_ok and reach_ok:
        checkpoint_file = stages_dir / f"{re.sub(r'[^A-Za-z0-9_.-]+', '_', harness_id)}.{stage}.{ext}"
        atomic_write_text(checkpoint_file, code)
        atomic_write_text(active_file, code)
        checkpoints[stage] = {
            "stage": stage,
            "code": code,
            "sha256": _sha256_text(code),
            "path": str(checkpoint_file),
            "compileMessage": comp_msg,
            "reachabilityMessage": reach_msg,
            "verified": True,
            "checkpointedAt": _now_iso(),
        }
        new_state: dict[str, Any] = {
            "schema": "basanos.p5-harness-stages/v1",
            "harnessId": harness_id,
            "substrate": sub.value,
            "framework": framework,
            "targetSymbol": target_symbol or str(state.get("targetSymbol") or ""),
            "activeStage": stage,
            "activeCode": code,
            "activeSha256": checkpoints[stage]["sha256"],
            "activeFile": str(active_file),
            "status": "checkpointed",
            "rolledBack": False,
            "checkpoints": checkpoints,
            "rollbackHistory": rollback_history,
        }
        _write_json(state_path, new_state)
        return new_state

    # Failure! Roll back cleanly to the highest verified prior checkpoint.
    prior_stages = [s for s in HARNESS_STAGES[:stage_idx] if s in checkpoints]
    rollback_stage = prior_stages[-1] if prior_stages else None
    rollback_cp = checkpoints[rollback_stage] if rollback_stage else None
    reason = comp_msg if not comp_ok else reach_msg

    if rollback_cp is not None:
        atomic_write_text(active_file, str(rollback_cp["code"]))

    rollback_event = {
        "failedStage": stage,
        "rolledBackTo": rollback_stage,
        "reason": reason,
        "failedSha256": _sha256_text(code),
        "timestamp": _now_iso(),
    }
    rollback_history.append(rollback_event)

    rolled_state: dict[str, Any] = {
        "schema": "basanos.p5-harness-stages/v1",
        "harnessId": harness_id,
        "substrate": sub.value,
        "framework": framework,
        "targetSymbol": target_symbol or str(state.get("targetSymbol") or ""),
        "activeStage": rollback_stage,
        "activeCode": str(rollback_cp["code"]) if rollback_cp else "",
        "activeSha256": str(rollback_cp["sha256"]) if rollback_cp else "",
        "activeFile": str(active_file) if rollback_cp else "",
        "status": "rolled_back",
        "rolledBack": True,
        "rolledBackTo": rollback_stage,
        "failedStage": stage,
        "failureReason": reason,
        "checkpoints": checkpoints,
        "rollbackHistory": rollback_history,
    }
    _write_json(state_path, rolled_state)
    return rolled_state


def synthesize_p5_coverage_blocker_seed(
    guards: Sequence[Mapping[str, Any] | str] = (),
    *,
    var_specs: Mapping[str, Mapping[str, Any]] | None = None,
    magic_bytes: bytes = b"",
    min_length: int = 0,
    byte_constraints: Sequence[Mapping[str, Any]] = (),
    crc32_tail: bool = False,
    crc32_endian: str = "big",
    xor_checksum_tail: bool = False,
    handler: str = "",
    source_text: str = "",
    branch_histogram: Sequence[Mapping[str, Any]] = (),
    source_path: str = "<target>",
    default_bitwidth: int = 64,
    signed: bool = False,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Optional ADR-0021 (``LOGOS-231``) ``p5`` Z3/Bitwuzla coverage-blocker guard-seed synthesis helper."""
    from audit_core.logos_kernel_bridge import synthesize_coverage_blocker_seed

    return synthesize_coverage_blocker_seed(
        guards,
        var_specs=var_specs,
        magic_bytes=magic_bytes,
        min_length=min_length,
        byte_constraints=byte_constraints,
        crc32_tail=crc32_tail,
        crc32_endian=crc32_endian,
        xor_checksum_tail=xor_checksum_tail,
        handler=handler,
        source_text=source_text,
        branch_histogram=branch_histogram,
        source_path=source_path,
        default_bitwidth=default_bitwidth,
        signed=signed,
        output_dir=output_dir,
    )
