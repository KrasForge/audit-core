"""Find the input that triggers a suspected bug, with Halmos.

A reviewer who promotes a finding can state its *bug condition*: a Solidity expression
over ``target`` that is true once the bug has happened. Halmos makes the arguments of one
call symbolic and looks for values after which ``!condition`` fails. Those values are the
triggering input.

What Halmos reports is a claim about a model of the EVM, and a target's own failing
``assert`` looks the same to it. So the input counts as solved only when ``forge`` runs the
call with those values and finds the condition true.

The search covers one call to one function by ``attacker``, an address with no role, from
the state that the constructor and the given setup leave. Finding nothing says nothing about longer sequences.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.frontend import FunctionNode, parse_sources
from audit_core.runner import audit_core_test_dir, audit_core_test_rel, run, save_raw, which

SOLVED = "solved"
NOT_FOUND = "not-found"
UNDECIDED = "undecided"
SKIPPED = "skipped"

_KEYS = {"contract", "function", "condition", "deploy", "setup", "imports"}
_SEARCH = "AuditCoreInputSearch"
_REPLAY = "AuditCoreInputReplay"
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_SYMBOL_RE = re.compile(r"^\s*(p_\w+)\s*=\s*(0x[0-9a-fA-F]+)\s*$")
_VERDICT_RE = re.compile(r"^\s*\[(PASS|FAIL|ERROR|TIMEOUT|UNKNOWN)\]\s*check_input\b", re.M)
_ELEMENTARY_RE = re.compile(r"^(?:u?int\d*|address|bool|bytes(?:[1-9]|[12]\d|3[0-2]))$")


@dataclass(frozen=True, slots=True)
class BugCondition:
    """The call to search and the condition that says the bug has happened."""

    contract: str
    function: str
    params: tuple[tuple[str, str], ...]  # (canonical type, or a contract's name; name)
    condition: str
    import_path: str
    deploy: str = ""
    setup: tuple[str, ...] = ()
    imports: tuple[str, ...] = ()
    pragma: str = "^0.8.13"


@dataclass(frozen=True, slots=True)
class SolvedInput:
    """The input that was found, or why there is none."""

    status: str
    reason: str = ""
    call: str = ""
    inputs: dict[str, str] = field(default_factory=dict)
    replay: str = ""

    def to_dict(self) -> dict:
        out: dict = {"status": self.status}
        if self.reason:
            out["reason"] = self.reason
        if self.call:
            out["call"] = self.call
            out["inputs"] = dict(self.inputs)
        return out


def condition_error(raw: object) -> str:
    """Why *raw* is not a usable ``bugCondition``, or ``""``."""
    if not isinstance(raw, dict):
        return "must be an object"
    if unknown := sorted(set(raw) - _KEYS):
        return f"unknown key(s) {', '.join(unknown)}; expected {', '.join(sorted(_KEYS))}"
    for key in ("contract", "function", "condition"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            return f"`{key}` is required"
    if not isinstance(raw.get("deploy", ""), str):
        return "`deploy` must be a string"
    for key in ("setup", "imports"):
        if not isinstance(raw.get(key, []), list) or not all(
                isinstance(line, str) for line in raw.get(key, [])):
            return f"`{key}` must be a list of strings"
    return ""


def _canonical(solidity_type: str) -> str:
    words = solidity_type.split()
    base = words[0] if words else ""
    return {"uint": "uint256", "int": "int256"}.get(base, base)


def _contract_names(sources: list[tuple[str, str]]) -> set[str]:
    return {name for _, text in sources
            for name in re.findall(r"^\s*(?:abstract\s+)?(?:contract|interface)\s+(\w+)", text, re.M)}


def resolve(raw: dict, sources: list[tuple[str, str]]) -> BugCondition | str:
    """Bind a ``bugCondition`` to the target's source, or say why that fails."""
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _compatible_pragma,
        _constructor_params,
        _deploy_target,
    )

    contract, wanted = raw["contract"].strip(), re.sub(r"\s", "", raw["function"])
    name, _, signature = wanted.partition("(")
    where = {node.name: (path, text, node) for path, text in sources
             for unit in parse_sources([(path, text)]) for node in unit.contracts}
    if contract not in where:
        return f"no contract {contract} in the target's sources"
    path, text, _ = where[contract]
    # The nearest declaration wins, so an override hides the function it replaces.
    found: dict[str, FunctionNode] = {}
    queue, seen = [contract], set()
    while queue:
        if (current := queue.pop(0)) in seen or current not in where:
            continue
        seen.add(current)
        node = where[current][2]
        for fn in node.functions:
            if fn.name == name:
                found.setdefault(",".join(_canonical(p.type) for p in fn.params), fn)
        queue += [base.rsplit(".", 1)[-1] for base in reversed(node.bases)]
    if signature:
        found = {k: fn for k, fn in found.items() if k == signature.rstrip(")")}
    callable_ = [fn for fn in found.values() if fn.visibility in ("public", "external")]
    if not callable_:
        return f"{contract} declares no public or external function {raw['function']}"
    if len(callable_) > 1:
        return f"{contract}.{name} is overloaded; give the full signature"
    params = tuple((_canonical(p.type), p.name or f"arg{i}")
                   for i, p in enumerate(callable_[0].params))
    known = _contract_names(sources)
    if odd := [t for t, _ in params if not _ELEMENTARY_RE.match(t) and t not in known]:
        return f"parameter type(s) {', '.join(odd)} cannot be made symbolic here"
    deploy = raw.get("deploy", "").strip().rstrip(";")
    lines = ([f"        target = {deploy};"] if deploy
             else _deploy_target(contract, _constructor_params(text, contract)))
    return BugCondition(
        contract=contract, function=name, params=params,
        condition=raw["condition"].strip().rstrip(";"), import_path=path,
        deploy="\n".join(lines), setup=tuple(raw.get("setup", [])),
        imports=tuple(raw.get("imports", [])), pragma=_compatible_pragma(text))


def _harness(bug: BugCondition, name: str, body: list[str]) -> str:
    return "\n".join([
        "// SPDX-License-Identifier: UNLICENSED",
        f"pragma solidity {bug.pragma};",
        "",
        'import {Test} from "forge-std/Test.sol";',
        f'import "{bug.import_path}";',
        *bug.imports,
        "",
        f"contract {name} is Test {{",
        f"    {bug.contract} internal target;",
        "    address internal constant attacker = address(0xA77AC4);",
        "",
        "    function setUp() public {",
        bug.deploy,
        *(f"        {line}" for line in bug.setup),
        "    }",
        "",
        *body,
        "}",
        "",
    ])


def _abi(solidity_type: str) -> str:
    """The type Halmos sees: a contract argument is an address."""
    return solidity_type if _ELEMENTARY_RE.match(solidity_type) else "address"


def _call(bug: BugCondition, args: Iterable[str]) -> str:
    return f"target.{bug.function}({', '.join(args)});"


def search_test(bug: BugCondition) -> str:
    """The Halmos check. It fails exactly for inputs that reach the condition."""
    params = ", ".join(f"{_abi(t)} {n}" for t, n in bug.params)
    args = (n if _abi(t) == t else f"{t}(payable({n}))" for t, n in bug.params)
    return _harness(bug, _SEARCH, [
        f"    function check_input({params}) public {{",
        "        vm.prank(attacker);",
        f"        {_call(bug, args)}",
        f"        assert(!({bug.condition}));",
        "    }",
    ])


def replay_test(bug: BugCondition, inputs: dict[str, str]) -> str:
    """The same call with the found values, for ``forge``."""
    values = [f"        {t} {n} = {inputs[n]};" for t, n in bug.params]
    return _harness(bug, _REPLAY, [
        "    function test_input() public {",
        *values,
        "        vm.prank(attacker);",
        f"        {_call(bug, (n for _, n in bug.params))}",
        f'        assertTrue({bug.condition}, "the bug condition does not hold");',
        "    }",
        "",
        "    // Passes when the condition holds without the call, so the call proves nothing.",
        "    function test_without_call() public {",
        *values,
        f'        assertTrue({bug.condition}, "the call is needed");',
        "    }",
    ])


def literal(solidity_type: str, word: int) -> str:
    """*word*, a 256-bit value from Halmos, as a Solidity literal of the type."""
    if solidity_type == "bool":
        return "true" if word else "false"
    if solidity_type == "address":
        return f"address(uint160({word:#x}))"
    if solidity_type.startswith("uint"):
        return f"{word:#x}" if solidity_type == "uint256" else f"{solidity_type}({word:#x})"
    if solidity_type.startswith("int"):
        bits = int(solidity_type[3:] or 256)
        word &= (1 << bits) - 1
        value = word - (1 << bits) if word >> (bits - 1) else word
        return f"type({solidity_type}).min" if value == -(1 << (bits - 1)) else str(value)
    return f"{solidity_type}(bytes32(uint256({word:#x})))"  # bytesN is left-aligned


def parse_inputs(output: str, params: tuple[tuple[str, str], ...]) -> dict[str, str] | None:
    """The first counterexample in Halmos's *output*, or None when it has none."""
    lines = _ANSI_RE.sub("", output).splitlines()
    start = next((i for i, ln in enumerate(lines) if ln.startswith("Counterexample")), None)
    if start is None:
        return None
    symbols: dict[str, int] = {}
    for line in lines[start + 1:]:
        if not (m := _SYMBOL_RE.match(line)):
            break
        symbols[m.group(1)] = int(m.group(2), 16)
    out = {}
    for solidity_type, name in params:
        # Halmos leaves out a parameter that does not matter: `p_<name>_<type>_<id>_<n>`.
        abi = _abi(solidity_type)
        known = re.compile(rf"p_{re.escape(name)}_{abi}_[0-9a-f]+_\d+")
        value = literal(abi, next((v for k, v in symbols.items() if known.fullmatch(k)), 0))
        out[name] = value if abi == solidity_type else f"{solidity_type}(payable({value}))"
    return out


def _replayed(repo: Path, rel: str, timeout: int) -> tuple[bool, str]:
    proc = run(["forge", "test", "--match-path", rel, "--json"], cwd=repo, timeout=timeout)
    results: dict = {}
    for line in (proc.stdout or "").splitlines():
        if line.startswith("{"):
            try:
                suites = json.loads(line)
            except ValueError:
                continue
            for suite in suites.values():
                if isinstance(suite, dict):
                    results.update(suite.get("test_results") or {})
    reached = results.get("test_input()")
    if reached is None:
        return False, "forge did not run the replay"
    if reached.get("status") != "Success":
        return False, f"the replay failed: {reached.get('reason') or 'no reason given'}"
    if (results.get("test_without_call()") or {}).get("status") == "Success":
        return False, "the condition already holds without the call"
    return True, ""


def solve(repo: Path, raw: dict, sources: list[tuple[str, str]], *,
          output_dir: Path | None = None, label: str = "input", timeout: int = 180) -> SolvedInput:
    """Search for an input that reaches the ``bugCondition`` *raw*, and replay it.

    Both tests are removed from the target afterwards. They need the target's test
    directory to compile, and a leftover would run with the target's own suite.
    """
    from audit_core.foundry_env import emission_blocker

    if problem := condition_error(raw):
        return SolvedInput(SKIPPED, f"bugCondition: {problem}")
    if not (repo / "foundry.toml").is_file():
        return SolvedInput(SKIPPED, "the target is not a Foundry project")
    for tool in ("halmos", "forge"):
        if not which(tool):
            return SolvedInput(SKIPPED, f"{tool} not found on PATH")
    bug = resolve(raw, sources)
    if isinstance(bug, str):
        return SolvedInput(SKIPPED, bug)
    if blocked := emission_blocker(repo, bug.pragma, "input search"):
        return SolvedInput(SKIPPED, blocked)

    folder = audit_core_test_dir(repo)
    created = [d for d in (folder, *folder.parents) if repo in d.parents and not d.exists()]
    folder.mkdir(parents=True, exist_ok=True)
    search, replay = folder / f"{_SEARCH}.t.sol", folder / f"{_REPLAY}.t.sol"
    try:
        write_text(search, search_test(bug))
        proc = run(["halmos", "--contract", _SEARCH, "--function", "check_input"],
                   cwd=repo, timeout=timeout)
        output = _ANSI_RE.sub("", f"{proc.stdout or ''}\n{proc.stderr or ''}")
        save_raw(output_dir, f"halmos-{label}", output)
        search.unlink()
        verdict = _VERDICT_RE.search(output)
        if verdict is None:
            return SolvedInput(UNDECIDED, "Halmos gave no verdict; the harness may not compile")
        if verdict.group(1) == "PASS":
            return SolvedInput(NOT_FOUND, "no input reaches the condition in one call from this "
                                          "setup, within Halmos's bounds")
        inputs = parse_inputs(output, bug.params) if verdict.group(1) == "FAIL" else None
        if inputs is None:
            return SolvedInput(UNDECIDED, "every call reverts from this setup"
                               if "all paths have been reverted" in output
                               else f"Halmos ended with {verdict.group(1)}")
        text = replay_test(bug, inputs)
        write_text(replay, text)
        ok, why = _replayed(repo, audit_core_test_rel(repo, replay.name), timeout)
        call = _call(bug, inputs.values())
        return (SolvedInput(SOLVED, "", call, inputs, text) if ok
                else SolvedInput(UNDECIDED, why, call, inputs))
    finally:
        search.unlink(missing_ok=True)
        replay.unlink(missing_ok=True)
        for path in created:
            if not any(path.iterdir()):
                path.rmdir()
