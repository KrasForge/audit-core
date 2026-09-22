"""Bounded source-backed exploration of coupled Solidity lifecycle state.

This deliberately interprets a small, exact subset, rather than dropping guards
from unsupported Solidity. The supplied specification binds deployment instances
and states the forbidden combinations; source code supplies guards and effects.
A witness is conditional model evidence, never an automatically confirmed bug.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from itertools import product

from audit_core.frontend import FunctionNode, _match_brace, parse_sources
from audit_core.kernel import strip_noncode


class Unsupported(ValueError):
    """The bounded model cannot decide this construct."""


class Reverted(Exception):
    """A modeled require failed; discard the entire transaction snapshot."""


@dataclass(frozen=True, slots=True)
class LifecycleSlot:
    instance: str
    field: str
    key: int | None

    def label(self) -> str:
        suffix = "" if self.key is None else f"[{self.key}]"
        return f"{self.instance}.{self.field}{suffix}"


@dataclass(frozen=True, slots=True)
class LifecycleVariable:
    name: str
    values: tuple[str, ...]
    keyed: bool


@dataclass(frozen=True, slots=True)
class LifecycleFunction:
    instance: str
    file: str
    node: FunctionNode
    statements: tuple[str, ...]


def _integer(value: object, name: str, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise Unsupported(f"{name} must be an integer from {low} to {high}.")
    return value


def _contract_body(text: str, name: str) -> str:
    match = re.search(rf"\bcontract\s+{re.escape(name)}\b[^{{]*\{{", text)
    if not match:
        raise Unsupported(f"Cannot locate concrete contract {name}.")
    start = match.end() - 1
    return text[start + 1:_match_brace(text, start)]


def _declarations(body: str) -> str:
    # Erase nested scopes, retaining only contract-level declarations. This
    # keeps a local enum or initializer from supplying another field's default.
    chars = list(body)
    pos = 0
    while pos < len(body):
        if body[pos] == "{":
            end = _match_brace(body, pos)
            chars[pos:end + 1] = " " * (end + 1 - pos)
            pos = end
        pos += 1
    return "".join(chars)


def _program(sources: list[tuple[str, str]], spec: dict, entities: tuple[int, ...]):
    instances = spec.get("instances")
    if not isinstance(instances, dict) or not 2 <= len(instances) <= 8:
        raise Unsupported("Specify between two and eight deployment instances.")
    units = parse_sources(sources)
    contracts = {(u.path, c.name): c for u in units for c in u.contracts}
    texts = {path: strip_noncode(text) for path, text in sources}
    variables: dict[tuple[str, str], LifecycleVariable] = {}
    functions: dict[tuple[str, str], LifecycleFunction] = {}
    links: dict[tuple[str, str], str] = {}
    initial: dict[LifecycleSlot, str] = {}
    gaps: list[str] = []
    for instance, binding in instances.items():
        if not isinstance(instance, str) or not re.fullmatch(r"[A-Za-z_]\w*", instance):
            raise Unsupported("Instance names must be identifiers.")
        if not isinstance(binding, dict):
            raise Unsupported(f"Invalid deployment binding for {instance}.")
        path, name = binding.get("file"), binding.get("contract")
        if not isinstance(path, str) or not isinstance(name, str):
            raise Unsupported(f"Specify a file and contract for {instance}.")
        contract = contracts.get((path, name))
        if contract is None or contract.kind != "contract" or contract.bases:
            raise Unsupported(f"{instance}: missing contract or unsupported inheritance.")
        receivers = binding.get("links", {})
        if not isinstance(receivers, dict):
            raise Unsupported(f"Invalid links for {instance}.")
        state_names = {v.name for v in contract.state_vars}
        for receiver, destination in receivers.items():
            if receiver not in state_names or destination not in instances:
                raise Unsupported(f"{instance}: a link names an unknown field or instance.")
            links[instance, receiver] = destination
        body = _contract_body(texts[path], name)
        enums = {
            enum: tuple(f"{enum}.{member.strip()}" for member in members.split(",") if member.strip())
            for enum, members in re.findall(r"\benum\s+(\w+)\s*\{([^{}]+)\}", body)
        }
        declarations = _declarations(body)
        for var in contract.state_vars:
            if var.name in receivers:
                continue
            kind = re.sub(r"\s+", "", var.type)
            mapping = re.fullmatch(r"mapping\(uint(?:256)?=>(\w+)\)", kind)
            value_type = mapping[1] if mapping else kind
            values = ("false", "true") if value_type == "bool" else enums.get(value_type)
            if not values or var.constant:
                gaps.append(f"{instance}.{var.name}: storage type is not modeled.")
                continue
            variable = LifecycleVariable(var.name, values, bool(mapping))
            variables[instance, var.name] = variable
            default = values[0]
            initializer = re.search(rf"\b{re.escape(var.name)}\s*=\s*([^;]+);", declarations)
            if initializer:
                default = re.sub(r"\s+", "", initializer[1])
                if mapping or default not in values:
                    raise Unsupported(f"{instance}.{var.name}: unsupported initial value.")
            for key in entities if mapping else (None,):
                initial[LifecycleSlot(instance, var.name, key)] = default
        names = [f.name for f in contract.functions if f.kind == "function"]
        for fn in contract.functions:
            if fn.kind == "constructor":
                # Link-only constructors describe the deployment already bound
                # by the spec. Any other setup may change initial state.
                statements = [s.strip() for s in fn.body.split(";") if s.strip()]
                for statement in statements:
                    match = re.fullmatch(r"(\w+)\s*=\s*(?:\w+\(\s*)?(\w+)\s*\)?", statement)
                    if not match or match[1] not in receivers or match[2] not in {p.name for p in fn.params}:
                        raise Unsupported(f"{instance}: constructor state effects are not modeled.")
                continue
            if fn.kind != "function":
                if fn.kind in ("fallback", "receive"):
                    gaps.append(f"{instance}.{fn.kind}: entry point is not modeled.")
                continue
            reason = ""
            if names.count(fn.name) != 1:
                reason = "overloaded function"
            elif fn.modifiers or fn.has_assembly:
                reason = "modifier or assembly"
            elif len(fn.params) > 1 or any(p.type not in ("uint", "uint256") or not p.name for p in fn.params):
                reason = "parameters outside the entity-key domain"
            elif fn.returns or fn.mutability in ("view", "pure", "payable"):
                reason = "return value or unsupported mutability"
            elif re.search(r"[{}]|\b(?:if|else|for|while|try|catch|return|unchecked)\b", fn.body):
                reason = "branch, loop, return or exception handler"
            if reason:
                gaps.append(f"{instance}.{fn.name}: {reason} is not modeled.")
                continue
            statements = tuple(s.strip() for s in fn.body.split(";") if s.strip())
            if fn.body.strip() and not fn.body.rstrip().endswith(";"):
                gaps.append(f"{instance}.{fn.name}: incomplete statement.")
                continue
            functions[instance, fn.name] = LifecycleFunction(instance, path, fn, statements)
    return variables, functions, links, initial, gaps


def _key(expression: str, env: dict[str, int], entities: tuple[int, ...]) -> int:
    if expression in env:
        result = env[expression]
    elif re.fullmatch(r"0|[1-9][0-9]*", expression):
        result = int(expression)
    else:
        raise Unsupported(f"Entity expression {expression!r} is not modeled.")
    if result not in entities:
        raise Unsupported(f"Entity {result} is outside the configured domain.")
    return result


def _slot(expression, instance, env, entities, variables):
    match = re.fullmatch(r"(\w+)(?:\[(\w+)\])?", expression)
    if not match or (instance, match[1]) not in variables:
        raise Unsupported(f"{instance}: unknown state expression {expression!r}.")
    variable = variables[instance, match[1]]
    if variable.keyed != bool(match[2]):
        raise Unsupported(f"{instance}.{variable.name}: entity key does not match storage.")
    return LifecycleSlot(instance, variable.name, _key(match[2], env, entities) if variable.keyed else None)


def _condition(expression, instance, caller, env, entities, variables, links, state):
    expression = re.sub(r"\s+", "", expression)
    auth = re.fullmatch(r"msg.sender(==|!=)address\((\w+)\)", expression)
    if auth:
        if (instance, auth[2]) not in links:
            raise Unsupported(f"{instance}: caller check has an unresolved receiver.")
        equal = caller == links[instance, auth[2]]
        return equal if auth[1] == "==" else not equal
    comparison = re.fullmatch(r"([\w\[\]]+)(==|!=)([\w.]+)", expression)
    if comparison:
        slot = _slot(comparison[1], instance, env, entities, variables)
        if comparison[3] not in variables[instance, slot.field].values:
            raise Unsupported(f"{instance}: guard value is not modeled.")
        equal = state[slot] == comparison[3]
        return equal if comparison[2] == "==" else not equal
    negated = expression.startswith("!")
    slot = _slot(expression[1:] if negated else expression, instance, env, entities, variables)
    if variables[instance, slot.field].values != ("false", "true"):
        raise Unsupported(f"{instance}: a boolean guard is required.")
    return (state[slot] == "true") != negated


def _execute(function, arguments, caller, state, variables, functions, links, entities, events, stack=()):
    identity = (function.instance, function.node.name)
    if identity in stack or len(stack) >= 8:
        raise Unsupported("Recursive calls or call depth above eight are not modeled.")
    env = dict(zip((p.name for p in function.node.params), arguments, strict=True))
    instance = function.instance
    for statement in function.statements:
        guard = re.fullmatch(r"require\s*\((.*)\)", statement, re.S)
        if guard:
            # strip_noncode blanks a revert message. Reject every other second
            # argument instead of treating an effectful expression as a string.
            args = guard[1].split(",")
            if len(args) > 2 or (len(args) == 2 and args[1].strip()):
                raise Unsupported(f"{instance}: require arguments are not modeled.")
            if not _condition(args[0], instance, caller, env, entities, variables, links, state):
                raise Reverted
            continue
        assignment = re.fullmatch(r"([\w\s\[\]]+)=(?!=)([\w.\s]+)", statement)
        if assignment:
            slot = _slot(re.sub(r"\s+", "", assignment[1]), instance, env, entities, variables)
            value = re.sub(r"\s+", "", assignment[2])
            if value not in variables[instance, slot.field].values:
                raise Unsupported(f"{instance}: assignment value is not modeled.")
            events.append({"slot": slot.label(), "before": state[slot], "after": value,
                           "file": function.file, "line": function.node.line,
                           "function": f"{instance}.{function.node.name}"})
            state[slot] = value
            continue
        call = re.fullmatch(r"(?:(\w+)\.)?(\w+)\s*\(\s*(\w*)\s*\)", statement)
        if call:
            destination = links.get((instance, call[1])) if call[1] else instance
            callee = functions.get((destination, call[2]))
            if callee is None or (call[1] and not callee.node.reachable) or (not call[1] and callee.node.visibility == "external"):
                raise Unsupported(f"{instance}: unresolved or inaccessible call {statement!r}.")
            args = (_key(call[3], env, entities),) if call[3] else ()
            if len(args) != len(callee.node.params):
                raise Unsupported(f"{instance}: call argument count does not match.")
            _execute(callee, args, instance if call[1] else caller, state, variables,
                     functions, links, entities, events, (*stack, identity))
            continue
        raise Unsupported(f"{instance}.{function.node.name}: statement {statement!r} is not modeled.")


def _invariants(spec, variables, entities):
    invariants = spec.get("invariants")
    if not isinstance(invariants, list) or not 1 <= len(invariants) <= 64:
        raise Unsupported("Specify between one and 64 forbidden-state invariants.")
    result = []
    seen = set()
    for invariant in invariants:
        if not isinstance(invariant, dict) or not isinstance(invariant.get("id"), str) or not invariant["id"]:
            raise Unsupported("Each invariant needs a nonempty id.")
        if invariant["id"] in seen:
            raise Unsupported("Invariant ids must be unique.")
        seen.add(invariant["id"])
        clauses = invariant.get("forbidden")
        if not isinstance(clauses, list) or not 2 <= len(clauses) <= 16:
            raise Unsupported("Each invariant needs between two and 16 forbidden-state clauses.")
        checked = []
        for clause in clauses:
            if not isinstance(clause, dict):
                raise Unsupported("A forbidden-state clause must be an object.")
            instance, field = clause.get("instance"), clause.get("field")
            if not isinstance(instance, str) or not isinstance(field, str):
                raise Unsupported("A clause must name an instance and field.")
            variable = variables.get((instance, field))
            value = clause.get("value")
            value = str(value).lower() if type(value) is bool else value
            if variable is None or not isinstance(value, str) or value not in variable.values:
                raise Unsupported("A clause names an unknown field or state value.")
            checked.append((instance, field, variable.keyed, value))
        if len({c[0] for c in checked}) < 2:
            raise Unsupported("An invariant must relate at least two deployment instances.")
        for entity in entities if any(c[2] for c in checked) else (None,):
            result.append((invariant["id"], entity, tuple(
                (LifecycleSlot(i, f, entity if keyed else None), value)
                for i, f, keyed, value in checked)))
    return result


def analyze_joint_lifecycle(sources: list[tuple[str, str]], spec: dict | None) -> dict:
    """Explore committed states, preserving call order, entity keys and rollback.

    Unsupported paths stop with a coverage gap. They never produce a partial
    committed state. Only source-derived transactions enter witness traces.
    """
    base = {"status": "not-requested", "counterexamples": [], "coverageLimitations": [],
            "statesExplored": 0, "bounds": {}, "assumptions": [
                "Deployment links are supplied by the specification and must be verified.",
                "Initial lifecycle state comes from declarations and Solidity defaults.",
                "One external actor calls the configured instances on the same chain.",
                "Invariants apply at transaction boundaries to the same entity key.",
                "Counterexamples require EVM replay before they can confirm a vulnerability.",
            ]}
    if spec is None:
        return base
    try:
        if not isinstance(spec, dict):
            raise Unsupported("The coupling specification must be a JSON object.")
        raw_entities = spec.get("entities", [0, 1])
        if not isinstance(raw_entities, list) or not 1 <= len(raw_entities) <= 8:
            raise Unsupported("Specify between one and eight entity keys.")
        entities = tuple(_integer(v, "Entity key", 0, 2**256 - 1) for v in raw_entities)
        if len(set(entities)) != len(entities):
            raise Unsupported("Entity keys must be unique.")
        depth = _integer(spec.get("maxDepth", 4), "maxDepth", 1, 12)
        limit = _integer(spec.get("maxStates", 10000), "maxStates", 1, 50000)
        variables, functions, links, initial, gaps = _program(sources, spec, entities)
        invariants = _invariants(spec, variables, entities)
        slots = tuple(sorted(initial, key=lambda s: s.label()))
        if not slots:
            raise Unsupported("No lifecycle storage was modeled.")
        actions = [(f, args) for f in functions.values() if f.node.reachable
                   for args in product(entities, repeat=len(f.node.params))]
        if not actions:
            gaps.append("No public or external lifecycle actions were modeled.")
        def snapshot(state):
            return tuple(state[s] for s in slots)
        queue = deque([(initial, ())])
        visited = {snapshot(initial)}
        witnesses = {}
        truncated = False
        while queue:
            state, trace = queue.popleft()
            for ident, entity, clauses in invariants:
                if (ident, entity) not in witnesses and all(state[s] == value for s, value in clauses):
                    witnesses[ident, entity] = {
                        "invariantId": ident, "entity": entity, "evidence": "model-counterexample",
                        "trace": list(trace), "violatedState": {s.label(): state[s] for s, _ in clauses},
                    }
            if len(trace) >= depth:
                truncated = True
                continue
            for function, arguments in actions:
                updated = dict(state)
                events: list[dict] = []
                try:
                    _execute(function, arguments, "<external-actor>", updated, variables,
                             functions, links, entities, events)
                except Reverted:
                    continue
                except Unsupported as exc:
                    gaps.append(str(exc))
                    continue
                key = snapshot(updated)
                if key in visited:
                    continue
                if len(visited) >= limit:
                    truncated = True
                    continue
                visited.add(key)
                step = {"instance": function.instance, "function": function.node.name,
                        "arguments": list(arguments), "caller": "<external-actor>",
                        "file": function.file, "line": function.node.line, "writes": events}
                queue.append((updated, (*trace, step)))
        base.update({"status": "counterexample" if witnesses else "incomplete" if gaps else "no-counterexample-within-bounds",
                     "counterexamples": list(witnesses.values()),
                     "coverageLimitations": sorted(set(gaps)), "statesExplored": len(visited),
                     "bounds": {"maxDepth": depth, "maxStates": limit, "entities": list(entities),
                                "limitReached": truncated},
                     "initialState": {s.label(): initial[s] for s in slots},
                     "actionsModeled": len(actions)})
    except (Unsupported, TypeError, KeyError, ValueError) as exc:
        base.update(status="incomplete", coverageLimitations=[str(exc)])
    return base
