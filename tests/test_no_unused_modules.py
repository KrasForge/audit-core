"""Every module is reached by the shipped code, not only by its own tests.

Twenty modules had passing tests and no caller. Each looked like a
feature in the documentation, and none ran in an audit.
"""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "audit_core"

#: Shared code that the packs in the ``audit-packs`` repository import.
FOR_PACKS = {"clippy_common", "fuzz_gen_common", "pack_check_common", "scout_common"}

#: A module that is built and tested but has no caller yet says so with this line. The
#: line goes when the module gets a caller.
MARK = "# Not connected yet: no command or tool reaches this module."


def _names() -> dict[str, Path]:
    out = {}
    for path in SRC.rglob("*.py"):
        parts = path.relative_to(SRC.parent).with_suffix("").parts
        out[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = path
    return out


def _referenced(module: str, path: Path) -> set[str]:
    package = module.split(".") if path.name == "__init__.py" else module.split(".")[:-1]
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom):
            up = package[:len(package) - node.level + 1] if node.level else []
            base = ".".join([*up, *([node.module] if node.module else [])])
            found.update([base, *(f"{base}.{a.name}" for a in node.names)])
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            # Passes and tools are loaded by name from tables.
            found.add("name:" + node.value.rsplit(".", 1)[-1])
    return found


def _waiting(modules: dict[str, Path]) -> set[str]:
    return {m for m, p in modules.items() if MARK in p.read_text(encoding="utf-8")}


def _used(modules: dict[str, Path]) -> set[str]:
    """What the connected modules refer to. A caller that is not connected is no caller."""
    waiting = _waiting(modules)
    return {name for m, p in modules.items() if m not in waiting
            for name in _referenced(m, p) - {m}}


def test_every_module_has_a_caller() -> None:
    modules = _names()
    used = _used(modules)
    unused = {
        m for m, p in modules.items()
        if p.name not in ("__init__.py", "__main__.py")
        and m not in used and f"name:{m.rsplit('.', 1)[-1]}" not in used}
    assert {m.removeprefix("audit_core.") for m in unused - _waiting(modules)} == FOR_PACKS


def test_a_connected_module_is_not_marked_as_waiting() -> None:
    modules = _names()
    assert not _waiting(modules) & _used(modules)
