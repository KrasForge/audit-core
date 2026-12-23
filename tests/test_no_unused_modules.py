"""Every module is reached by the shipped code, not only by its own tests.

Twenty modules with 2,600 lines had passing tests and no caller. Each looked like a
feature in the documentation, and none ran in an audit.
"""

import ast
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "src" / "audit_core"

#: Shared code that the packs in the ``audit-packs`` repository import.
FOR_PACKS = {"clippy_common", "fuzz_gen_common", "pack_check_common", "scout_common"}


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


def test_every_module_has_a_caller() -> None:
    modules = _names()
    used = {name for m, p in modules.items() for name in _referenced(m, p) - {m}}
    unused = {
        m.removeprefix("audit_core.") for m, p in modules.items()
        if p.name not in ("__init__.py", "__main__.py")
        and m not in used and f"name:{m.rsplit('.', 1)[-1]}" not in used}
    assert unused == FOR_PACKS
