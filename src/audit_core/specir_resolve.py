"""Which getters a contract really has, for generated tests that call them.

A generated test lands in the target's own test folder. One call to a member that does not
exist fails the build of every test there.
"""

from __future__ import annotations

from audit_core.frontend import ContractNode, parse_sources


def _keys(solidity_type: str) -> int:
    """How many arguments the getter of a public state variable takes."""
    return solidity_type.count("mapping") + solidity_type.count("[")


def _own(node: ContractNode) -> set[tuple[str, int]]:
    return {(fn.name, len(fn.params)) for fn in node.functions
            if fn.name and fn.visibility in ("public", "external")} | {
            (var.name, _keys(var.type)) for var in node.state_vars if var.visibility == "public"}


def getters(source_text: str, contract: str) -> set[tuple[str, int]] | None:
    """``(name, number of arguments)`` of everything callable on *contract*.

    Follows the bases that *source_text* declares. None when it does not declare
    *contract*, which says nothing about what the contract has.
    """
    nodes = {node.name: node for unit in parse_sources([("", source_text)])
             for node in unit.contracts}
    if contract not in nodes:
        return None
    out: set[tuple[str, int]] = set()
    queue, seen = [contract], set()
    while queue:
        name = queue.pop()
        if name in seen or name not in nodes:
            continue
        seen.add(name)
        out |= _own(nodes[name])
        queue += [base.rsplit(".", 1)[-1] for base in nodes[name].bases]
    return out
