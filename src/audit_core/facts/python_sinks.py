"""Which Python calls are dangerous sinks, decided per *argument* (BAS-FIX-03).

The extractor used to match a sink on the last name of the call alone. That made
``conn.execute("... WHERE name = ?", (name,))`` a SQL injection and ``json.loads``
a deserialisation gadget, while ``urlopen``, ``ET.fromstring`` and ``ctypes.CDLL``
were no sinks at all. A call is a sink here when the argument that is *interpreted*
(the statement, the URL, the template, the library path) is not provably constant.

Pure: takes an AST, returns value objects, touches no file.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator, Mapping
from dataclasses import dataclass

#: Kinds recorded as facts because the call is still an external effect, which
#: ``effect_scan`` orders against state mutations, but which taint cannot exploit.
PARAMETERIZED_QUERY = "parameterized_query_binding"
CONSTANT_ARGUMENT = "constant_argument_call"
BENIGN_SINK_KINDS = frozenset({PARAMETERIZED_QUERY, CONSTANT_ARGUMENT})

#: Dangerous, but nothing outside the process sees them happen, so ``effect_scan`` does
#: not order them against state mutations: parsing XML before a write is no hazard.
PURE_SINK_KINDS = frozenset({
    "unsafe_deserialization", "yaml_unsafe_load", "xxe_xml_parse", "ssti_html_unescaped",
    "jwt_weak_verify", "bytecode_compile_exec", "unbounded_pow_recursion"})

#: Wrong whatever reaches them: the token is the attacker's by definition, so a
#: finding does not wait for a dataflow edge from an entrypoint.
SELF_EVIDENT_SINK_KINDS = frozenset({"jwt_weak_verify"})

SINK_CWE: dict[str, str] = {
    "sql_query_string": "CWE-89",
    "python_system": "CWE-78",
    "python_popen": "CWE-78",
    "subprocess_shell": "CWE-78",
    "python_eval": "CWE-95",
    "python_exec": "CWE-95",
    "unsafe_deserialization": "CWE-502",
    "ssrf_request": "CWE-918",
    "xxe_xml_parse": "CWE-611",
    "ssti_html_unescaped": "CWE-1336",
    "yaml_unsafe_load": "CWE-502",
    "jwt_weak_verify": "CWE-347",
    "native_ffi_dlopen": "CWE-114",
    "bytecode_compile_exec": "CWE-94",
    "unbounded_pow_recursion": "CWE-400",
}

#: HS256 needs a key of at least the hash's size (RFC 7518, 3.2).
_MIN_HMAC_KEY_BYTES = 32

_SQL_METHODS = frozenset({"execute", "executemany", "executescript"})
_SQL_TEXT = frozenset({"sqlalchemy.text", "sqlalchemy.sql.text", "sqlalchemy.sql.expression.text"})
_SQL_BUILDERS = frozenset({"select", "insert", "update", "delete"})

#: Fully qualified call -> (kind, position of the interpreted argument, its keywords).
_BY_NAME: dict[str, tuple[str, int, tuple[str, ...]]] = {}


def _register(kind: str, names: str, position: int = 0, keywords: tuple[str, ...] = ()) -> None:
    for name in names.split():
        _BY_NAME[name] = (kind, position, keywords)


_register("unsafe_deserialization", """
    pickle.loads pickle.load pickle.Unpickler _pickle.loads _pickle.load marshal.load
    shelve.open dill.loads dill.load cloudpickle.loads cloudpickle.load
    jsonpickle.decode torch.load""")
_register("bytecode_compile_exec", "marshal.loads compile builtins.compile")
_register("bytecode_compile_exec", """
    imp.load_compiled importlib.machinery.SourcelessFileLoader
    importlib.machinery.SourceFileLoader importlib.util.spec_from_file_location""",
          1, ("path", "pathname", "location"))
_register("bytecode_compile_exec", "importlib._bootstrap_external._code_to_timestamp_pyc")
_register("ssrf_request", "urllib.request.urlopen urllib.request.urlretrieve", 0, ("url",))
for _client in ("requests", "requests.Session()", "requests.session()", "httpx", "httpx.Client()",
                "httpx.AsyncClient()", "aiohttp.ClientSession()"):
    for _verb in ("get", "post", "put", "patch", "delete", "head", "options"):
        _register("ssrf_request", f"{_client}.{_verb}", 0, ("url",))
    for _verb in ("request", "stream"):
        _register("ssrf_request", f"{_client}.{_verb}", 1, ("url",))
_register("xxe_xml_parse", """
    xml.etree.ElementTree.fromstring xml.etree.ElementTree.parse xml.etree.ElementTree.XML
    xml.etree.ElementTree.iterparse xml.sax.parseString xml.sax.parse
    xml.dom.minidom.parseString xml.dom.minidom.parse
    lxml.etree.fromstring lxml.etree.XML lxml.etree.parse""", 0, ("text", "source"))
_register("ssti_html_unescaped", """
    jinja2.Template jinja2.Environment().from_string flask.render_template_string
    jinja2.sandbox.SandboxedEnvironment().from_string
    markupsafe.Markup flask.Markup django.utils.safestring.mark_safe""", 0, ("source",))
_register("yaml_unsafe_load", """
    yaml.load yaml.load_all yaml.unsafe_load yaml.unsafe_load_all
    yaml.full_load yaml.full_load_all""", 0, ("stream",))
_register("native_ffi_dlopen", """
    ctypes.CDLL ctypes.WinDLL ctypes.PyDLL ctypes.OleDLL ctypes.cdll.LoadLibrary
    ctypes.windll.LoadLibrary cffi.FFI().dlopen""", 0, ("name",))

_register("subprocess_shell", """
    subprocess.run subprocess.call subprocess.check_call subprocess.check_output
    subprocess.Popen""", 0, ("args",))

#: Matched on the method name alone, as before: ``redis.eval(script)`` and
#: ``os.system`` reach an interpreter whatever the receiver is called.
_BY_METHOD = {"system": "python_system", "popen": "python_popen",
              "eval": "python_eval", "exec": "python_exec"}


@dataclass(frozen=True, slots=True)
class PythonSink:
    kind: str
    target: str
    line: int


def _bound_names(target: ast.AST) -> Iterator[str]:
    for node in ast.walk(target):
        if isinstance(node, ast.Name):
            yield node.id


class _Bindings:
    """What every name in one scope is bound to. ``None`` marks an unknown value."""

    # mutable builder: filled once by __init__, then only read
    def __init__(self, scope: ast.AST, *, nested: bool) -> None:
        self.values: dict[str, list[ast.expr | None]] = {}
        self.contexts: dict[str, ast.expr] = {}
        nodes = list(ast.walk(scope)) if nested else list(_own_nodes(scope))
        for node in nodes:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    self._assign(target, node.value)
            elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
                if node.value is not None:
                    self._assign(node.target, node.value)
            elif isinstance(node, ast.AugAssign):
                # `q += x` keeps q constant only when x is.
                self._assign(node.target, node.value)
            elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                self._unknown(node.target)
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                self._unknown(node.optional_vars)
                if isinstance(node.optional_vars, ast.Name):
                    self.contexts[node.optional_vars.id] = node.context_expr
            elif isinstance(node, ast.arg):
                self.values.setdefault(node.arg, []).append(None)
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self.values.setdefault(node.name, []).append(None)
            elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
                self.values.setdefault(node.name, []).append(None)

    def _assign(self, target: ast.AST, value: ast.expr) -> None:
        if isinstance(target, ast.Name):
            self.values.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Subscript, ast.Attribute)):
            # `TABLE[k] = v` changes TABLE, not the index.
            root: ast.AST = target
            while isinstance(root, (ast.Subscript, ast.Attribute)):
                root = root.value
            if isinstance(root, ast.Name):
                self.values.setdefault(root.id, []).append(value)
        else:
            self._unknown(target)

    def _unknown(self, target: ast.AST) -> None:
        for name in _bound_names(target):
            self.values.setdefault(name, []).append(None)


def _own_nodes(module: ast.AST) -> Iterator[ast.AST]:
    """Nodes of *module* outside its functions, plus what those declare global."""
    stack = list(ast.iter_child_nodes(module))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            shared = {n for g in ast.walk(node) if isinstance(g, ast.Global) for n in g.names}
            for sub in ast.walk(node):
                targets = (sub.targets if isinstance(sub, ast.Assign)
                           else [sub.target] if isinstance(sub, ast.AugAssign) else [])
                if any(isinstance(t, ast.Subscript) or n in shared
                       for t in targets for n in _bound_names(t)):
                    yield sub
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def import_aliases(tree: ast.AST) -> dict[str, str]:
    """Local name -> qualified name, for every import in the file."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    out[alias.asname] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for alias in node.names:
                out[alias.asname or alias.name] = f"{node.module}.{alias.name}"
    return out


def config_literals(tree: ast.AST) -> dict[str, str]:
    """``<anything>.config["KEY"] = "literal"`` assignments, by key."""
    out: dict[str, str] = {}
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            continue
        for target in node.targets:
            if (isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant)
                    and isinstance(target.value, ast.Attribute) and target.value.attr == "config"):
                out[str(target.slice.value)] = node.value.value
    return out


class PythonSinkFinder:
    """Finds the sinks of the functions of one module."""

    # mutable builder: memoises nothing across functions but the module bindings
    def __init__(self, tree: ast.Module, config: Mapping[str, str] | None = None) -> None:
        self._aliases = import_aliases(tree)
        self._module = _Bindings(tree, nested=False)
        self._config = config or {}
        self._local = self._module

    def find(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> list[PythonSink]:
        self._local = _Bindings(function, nested=True)
        out: list[PythonSink] = []
        inside_execute: set[int] = set()
        for node in ast.walk(function):
            if not isinstance(node, ast.Call):
                continue
            if _method(node) in _SQL_METHODS and node.args:
                inside_execute.add(id(node.args[0]))
            if id(node) in inside_execute and self._name(node.func) in _SQL_TEXT:
                continue
            kind = self._classify(node)
            if kind:
                out.append(PythonSink(kind, _source(node.func), node.lineno))
        out.extend(self._unbounded_pow(function))
        # `execute(select(..).where(text(x)))` is one injection, seen at two calls.
        return list({(s.kind, s.line): s for s in reversed(out)}.values())[::-1]

    # -- names ---------------------------------------------------------------

    def _bindings(self, name: str) -> list[ast.expr | None]:
        return self._local.values.get(name) or self._module.values.get(name) or []

    def _name(self, node: ast.AST, depth: int = 0) -> str:
        """Qualified dotted name; ``f(...)`` becomes ``f()``, ``""`` when there is none."""
        if depth > 8:
            return ""
        if isinstance(node, ast.Name):
            context = self._local.contexts.get(node.id)
            if context is not None:
                return self._name(context, depth + 1)
            bound = self._bindings(node.id)
            if len(bound) == 1 and isinstance(bound[0], (ast.Call, ast.Attribute)):
                resolved = self._name(bound[0], depth + 1)
                if resolved:
                    return resolved
            return self._aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._name(node.value, depth + 1)
            return f"{base}.{node.attr}" if base else ""
        if isinstance(node, ast.Call):
            base = self._name(node.func, depth + 1)
            return f"{base}()" if base else ""
        return ""

    # -- constants -----------------------------------------------------------

    def _constant(self, node: ast.AST | None, seen: frozenset[str] = frozenset()) -> bool:
        """Whether *node* can only take values that the source itself spells out."""
        if isinstance(node, ast.Constant):
            return True
        if isinstance(node, ast.Name):
            if node.id in seen:
                return True  # `q = q + "..."`: decided by its other bindings
            bound = self._bindings(node.id)
            return bool(bound) and all(self._constant(v, seen | {node.id}) for v in bound)
        if isinstance(node, ast.JoinedStr):
            return all(self._constant(v, seen) for v in node.values)
        if isinstance(node, ast.FormattedValue):
            return self._constant(node.value, seen)
        if isinstance(node, ast.BinOp):
            return self._constant(node.left, seen) and self._constant(node.right, seen)
        if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
            return all(self._constant(v, seen) for v in node.elts)
        if isinstance(node, ast.Dict):
            return all(k is not None and self._constant(k, seen) for k in node.keys) \
                and all(self._constant(v, seen) for v in node.values)
        if isinstance(node, ast.IfExp):
            return self._constant(node.body, seen) and self._constant(node.orelse, seen)
        if isinstance(node, ast.BoolOp):
            return all(self._constant(v, seen) for v in node.values)
        if isinstance(node, ast.Subscript):
            # An allow-list: the request picks the key, the source wrote the value.
            return self._constant(node.value, seen)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr == "get" and node.args:
                return self._constant(node.func.value, seen) \
                    and all(self._constant(a, seen) for a in node.args[1:])
            if node.func.attr in ("strip", "encode", "decode", "lower", "upper"):
                return self._constant(node.func.value, seen)
        return False

    def _literal(self, node: ast.AST | None, depth: int = 0) -> object:
        """The one literal *node* stands for, or ``None``."""
        if isinstance(node, ast.Constant):
            return node.value
        if depth > 8 or node is None:
            return None
        if isinstance(node, ast.Name):
            bound = self._bindings(node.id)
            return self._literal(bound[0], depth + 1) if len(bound) == 1 else None
        key: ast.AST | None = None
        base: ast.AST | None = None
        if isinstance(node, ast.Subscript):
            base, key = node.value, node.slice
        elif isinstance(node, ast.Call) and _method(node) == "get" and node.args \
                and isinstance(node.func, ast.Attribute):
            base, key = node.func.value, node.args[0]
        if isinstance(base, ast.Attribute) and base.attr == "config" and isinstance(key, ast.Constant):
            return self._config.get(str(key.value))
        return None

    # -- sinks ---------------------------------------------------------------

    def _classify(self, call: ast.Call) -> str:
        name = self._name(call.func)
        method = _method(call)
        if name == "jwt.decode":
            return "jwt_weak_verify" if self._weak_jwt(call) else ""
        if name in _SQL_TEXT:
            return "" if self._constant(_argument(call, 0, ("text",))) else "sql_query_string"
        if method in _SQL_METHODS and isinstance(call.func, ast.Attribute):
            return self._sql(call)
        if name in _BY_NAME:
            kind, position, keywords = _BY_NAME[name]
            return self._named(call, name, kind, position, keywords)
        if method in _BY_METHOD:
            argument = _argument(call, 0, ("command", "cmd", "source", "script"))
            if argument is None:
                return ""  # `model.eval()` interprets nothing
            return CONSTANT_ARGUMENT if self._constant(argument) else _BY_METHOD[method]
        return ""

    def _sql(self, call: ast.Call) -> str:
        statement = _argument(call, 0, ("query", "sql", "statement", "operation"))
        if statement is None:
            return ""
        if isinstance(statement, ast.Name):
            bound = self._bindings(statement.id)
            if len(bound) == 1 and isinstance(bound[0], ast.Call):
                statement = bound[0]
        if isinstance(statement, ast.Call) and self._name(statement.func) in _SQL_TEXT:
            statement = _argument(statement, 0, ("text",))
        if self._constant(statement) or self._built(statement):
            return PARAMETERIZED_QUERY
        return "sql_query_string"

    def _built(self, node: ast.AST | None) -> bool:
        """``select(User).where(...)``: the ORM binds every value, unless raw text is spliced in."""
        root = node
        while isinstance(root, (ast.Call, ast.Attribute)):
            if isinstance(root, ast.Call) and isinstance(root.func, ast.Name):
                break
            root = root.func if isinstance(root, ast.Call) else root.value
        if not (isinstance(root, ast.Call) and isinstance(root.func, ast.Name)
                and self._name(root.func).rsplit(".", 1)[-1] in _SQL_BUILDERS):
            return False
        return not any(
            isinstance(sub, ast.Call) and self._name(sub.func) in _SQL_TEXT
            and not self._constant(_argument(sub, 0, ("text",)))
            for sub in ast.walk(node or root))

    def _named(self, call: ast.Call, name: str, kind: str, position: int,
               keywords: tuple[str, ...]) -> str:
        argument = _argument(call, position, keywords)
        if argument is None:
            return ""
        if kind == "subprocess_shell" and not _is_literal(_argument(call, 99, ("shell",)), True):
            return ""  # an argument list never reaches a shell
        if kind == "ssrf_request":
            if isinstance(argument, ast.Call) \
                    and self._name(argument.func) == "urllib.request.Request":
                argument = _argument(argument, 0, ("url",)) or argument
            if self._fixed_host(argument):
                return CONSTANT_ARGUMENT
        if self._constant(argument):
            return "" if kind in PURE_SINK_KINDS else CONSTANT_ARGUMENT
        if kind == "yaml_unsafe_load" and name.startswith("yaml.load"):
            loader = self._name(_argument(call, 1, ("Loader",)) or call)
            if loader.rsplit(".", 1)[-1] in ("SafeLoader", "CSafeLoader"):
                return ""
        if kind == "xxe_xml_parse" and self._hardened_parser(_argument(call, 1, ("parser",))):
            return ""
        if name == "torch.load" and _is_literal(_argument(call, 99, ("weights_only",)), True):
            return ""
        return kind

    def _fixed_host(self, node: ast.AST | None, depth: int = 0) -> bool:
        """The URL starts with a scheme and a whole host that the source wrote.

        An allow-list check on a request's URL is not this: a redirect or a second
        DNS answer still leaves it, so ``urlopen(url)`` stays a sink after one.
        """
        prefix = ""
        while depth < 8:
            depth += 1
            if isinstance(node, ast.JoinedStr) and node.values:
                node = node.values[0]
            elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
                node = node.left
            elif isinstance(node, ast.Name) and len(self._bindings(node.id)) == 1:
                node = self._bindings(node.id)[0]
            else:
                break
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            prefix = node.value
        scheme, found, rest = prefix.partition("://")
        host, slash, _ = rest.partition("/")
        return bool(found and scheme and host and slash) and "%" not in host

    def _hardened_parser(self, node: ast.AST | None) -> bool:
        if isinstance(node, ast.Name):
            bound = self._bindings(node.id)
            node = bound[0] if len(bound) == 1 else None
        return (isinstance(node, ast.Call)
                and self._name(node.func).endswith("etree.XMLParser")
                and _is_literal(_argument(node, 99, ("resolve_entities",)), False)
                and _is_literal(_argument(node, 99, ("no_network",)), True))

    def _weak_jwt(self, call: ast.Call) -> bool:
        if any(kw.arg is None for kw in call.keywords):
            return False  # `**options`: nothing to read, so nothing is claimed
        options = _argument(call, 99, ("options",))
        if isinstance(options, ast.Name):
            bound = self._bindings(options.id)
            options = bound[0] if len(bound) == 1 else None
        if isinstance(options, ast.Dict):
            for key, value in zip(options.keys, options.values, strict=True):
                if isinstance(key, ast.Constant) and key.value == "verify_signature" \
                        and _is_literal(value, False):
                    return True
        algorithms = _argument(call, 2, ("algorithms",))
        if algorithms is None or not self._constant(algorithms):
            return True
        if any(isinstance(n, ast.Constant) and str(n.value).lower() == "none"
               for n in ast.walk(algorithms)):
            return True
        key_value = self._literal(_argument(call, 1, ("key",)))
        if isinstance(key_value, str):
            key_value = key_value.encode()
        return isinstance(key_value, bytes) and len(key_value) < _MIN_HMAC_KEY_BYTES

    def _unbounded_pow(self, function: ast.AST) -> Iterator[PythonSink]:
        """``a ** b`` in a recursive evaluator with no bound on either operand.

        ``9**9**9`` keeps an arithmetic "safe eval" busy for ever, with nothing
        but digits in the request.
        """
        functions = [n for n in ast.walk(function)
                     if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for fn in functions:
            calls = {n.func.id if isinstance(n.func, ast.Name) else _method(n)
                     for n in ast.walk(fn) if isinstance(n, ast.Call)}
            if fn.name not in calls:
                continue
            nested = {id(n) for inner in functions if inner is not fn and inner in ast.walk(fn)
                      for n in ast.walk(inner)}
            bounded = {
                name for n in ast.walk(fn) if isinstance(n, ast.Compare)
                and any(isinstance(op, (ast.Lt, ast.LtE, ast.Gt, ast.GtE)) for op in n.ops)
                for name in _bound_names(n)}
            for n in ast.walk(fn):
                if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Pow) and id(n) not in nested \
                        and not self._constant(n.right) \
                        and not bounded & set(_bound_names(n)):
                    yield PythonSink("unbounded_pow_recursion", _source(n), n.lineno)


def _method(call: ast.Call) -> str:
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return call.func.id if isinstance(call.func, ast.Name) else ""


def _argument(call: ast.Call, position: int, keywords: tuple[str, ...]) -> ast.expr | None:
    for kw in call.keywords:
        if kw.arg in keywords:
            return kw.value
    return call.args[position] if len(call.args) > position else None


def _is_literal(node: ast.AST | None, value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _source(node: ast.AST) -> str:
    try:
        return ast.unparse(node)
    except (ValueError, RecursionError):
        return ""
