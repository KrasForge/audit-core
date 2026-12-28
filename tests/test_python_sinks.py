"""Argument-aware Python sinks and the taint scan over them (BAS-FIX-03)."""

from __future__ import annotations

from pathlib import Path

import pytest

from audit_core.facts.app_extractor import extract_app_facts
from audit_core.substrates.p3_detectors import run_taint_scan

_HEAD = """
import ctypes, importlib.machinery, json, marshal, os, pickle, subprocess, urllib.request
import xml.etree.ElementTree as ET
import aiohttp, httpx, jinja2, jwt, lxml.etree, markupsafe, requests, sqlalchemy, torch, yaml
import defusedxml.ElementTree as DET
from flask import request
from sqlalchemy import select, text

TABLE = {"a": "liba.so"}
MUTABLE = {"a": "liba.so"}
BASE = "https://api.example.com/v1/"

def poison(k, v):
    MUTABLE[k] = v

"""


def _kinds(tmp_path: Path, body: str, *, tail: str = "") -> list[str]:
    lines = "\n".join("    " + ln for ln in body.strip("\n").splitlines())
    (tmp_path / "app.py").write_text(
        f"{_HEAD}\n@app.get('/x')\ndef handler(db, conn):\n    x = request.args.get('x')\n{lines}\n{tail}")
    found = run_taint_scan(extract_app_facts(tmp_path), repo=tmp_path)["findings"]
    return [f["sinkKind"] for f in found]


@pytest.mark.parametrize("body", [
    "db.execute(f'SELECT * FROM t WHERE n = {x}')",
    "db.execute('SELECT * FROM t WHERE n = ' + x)",
    "db.execute('SELECT * FROM t WHERE n = %s' % x)",
    "q = 'SELECT 1'\nq += x\ndb.execute(q)",
    "db.execute('SELECT * FROM ' + x + ' WHERE n = ?', (x,))",
    "db.execute(text('SELECT ' + x), {'n': 1})",
    "db.execute(select(User).where(text(x)))",
    "sqlalchemy.text('SELECT ' + x)",
])
def test_a_statement_built_from_input_is_sql_injection(tmp_path: Path, body: str):
    assert _kinds(tmp_path, body) == ["sql_query_string"]


@pytest.mark.parametrize("body", [
    "db.execute('SELECT * FROM t WHERE n = ?', (x,))",
    "q = 'SELECT * FROM t WHERE n = ?'\ndb.execute(q, (x,))",
    "db.execute(text('SELECT * FROM t WHERE n = :n'), {'n': x})",
    "stmt = text('SELECT * FROM t WHERE n = :n')\ndb.execute(stmt, {'n': x})",
    "db.execute(select(User).where(User.name == x))",
    "json.loads(x)",
    "json.load(x)",
    "yaml.safe_load(x)",
    "yaml.load(x, Loader=yaml.SafeLoader)",
    "yaml.load(x, yaml.CSafeLoader)",
    "torch.load(x, weights_only=True)",
    "DET.fromstring(x)",
    "ctypes.CDLL(TABLE[x])",
    "ctypes.CDLL(TABLE.get(x))",
    "requests.get(f'https://api.example.com/users/{x}')",
    "requests.get(BASE + x)",
    "subprocess.run(['ping', x])",
    "model.eval()",
    "markupsafe.Markup('<b>%s</b>') % x",
    "p = lxml.etree.XMLParser(resolve_entities=False, no_network=True)\nlxml.etree.fromstring(x, p)",
    "jwt.decode(x, 'k' * 1, **opts)",
    "jwt.decode(x, KEYS, algorithms=['RS256'])",
])
def test_safe_forms_are_silent(tmp_path: Path, body: str):
    assert _kinds(tmp_path, body) == []


@pytest.mark.parametrize("body,kind", [
    ("urllib.request.urlopen(x)", "ssrf_request"),
    ("urllib.request.urlopen(urllib.request.Request(x))", "ssrf_request"),
    ("if x in ALLOWED:\n    urllib.request.urlopen(x)", "ssrf_request"),
    ("requests.request('GET', x)", "ssrf_request"),
    ("s = requests.Session()\ns.post(url=x)", "ssrf_request"),
    ("with httpx.Client() as c:\n    c.get(x)", "ssrf_request"),
    ("requests.get('https://' + x + '/v1')", "ssrf_request"),
    ("requests.get(f'https://api.example.com{x}')", "ssrf_request"),
    ("ET.fromstring(x)", "xxe_xml_parse"),
    ("p = ET.XMLParser()\nET.fromstring(x, parser=p)", "xxe_xml_parse"),
    ("lxml.etree.fromstring(x)", "xxe_xml_parse"),
    ("jinja2.Template(x)", "ssti_html_unescaped"),
    ("jinja2.Environment().from_string(x)", "ssti_html_unescaped"),
    ("env = jinja2.Environment()\nenv.from_string(x)", "ssti_html_unescaped"),
    ("markupsafe.Markup(x)", "ssti_html_unescaped"),
    ("yaml.load(x)", "yaml_unsafe_load"),
    ("yaml.load(x, Loader=yaml.UnsafeLoader)", "yaml_unsafe_load"),
    ("yaml.full_load(x)", "yaml_unsafe_load"),
    ("jwt.decode(x, options={'verify_signature': False})", "jwt_weak_verify"),
    ("jwt.decode(x, KEY)", "jwt_weak_verify"),
    ("jwt.decode(x, 'short', algorithms=['HS256'])", "jwt_weak_verify"),
    ("jwt.decode(x, KEY, algorithms=['none'])", "jwt_weak_verify"),
    ("ctypes.CDLL(x)", "native_ffi_dlopen"),
    ("ctypes.CDLL(MUTABLE[x])", "native_ffi_dlopen"),
    ("ctypes.cdll.LoadLibrary(x)", "native_ffi_dlopen"),
    ("compile(x, '<s>', 'exec')", "bytecode_compile_exec"),
    ("marshal.loads(x)", "bytecode_compile_exec"),
    ("importlib.machinery.SourcelessFileLoader('m', x)", "bytecode_compile_exec"),
    ("pickle.loads(x)", "unsafe_deserialization"),
    ("torch.load(x)", "unsafe_deserialization"),
    ("subprocess.run('ping ' + x, shell=True)", "subprocess_shell"),
    ("os.system('ping ' + x)", "python_system"),
    ("client.eval(x, 0)", "python_eval"),
])
def test_new_and_kept_sinks_fire(tmp_path: Path, body: str, kind: str):
    assert _kinds(tmp_path, body) == [kind]


def test_unbounded_pow_needs_recursion_and_no_magnitude_guard(tmp_path: Path):
    walk = """
def ev(n):
    a, b = ev(n.left), ev(n.right)
    {guard}
    return a ** b
"""
    assert _kinds(tmp_path, "ev(x)", tail=walk.format(guard="pass")) == ["unbounded_pow_recursion"]
    guarded = walk.format(guard="if abs(b) > 100: raise ValueError")
    assert _kinds(tmp_path, "ev(x)", tail=guarded) == []
    assert _kinds(tmp_path, "ev(x)", tail="def ev(n):\n    return n ** n\n") == []


def test_jwt_key_set_in_another_file_is_found_without_an_entrypoint(tmp_path: Path):
    # VAmPI: connexion routes live in YAML, the key in config.py, the check in a model.
    (tmp_path / "config.py").write_text("vuln_app.app.config['SECRET_KEY'] = 'random'\n")
    model = tmp_path / "user_model.py"
    model.write_text("import jwt\ndef check(t):\n    return jwt.decode("
                     "t, vuln_app.app.config.get('SECRET_KEY'), algorithms=['HS256'])\n")
    [finding] = run_taint_scan(extract_app_facts(tmp_path))["findings"]
    assert (finding["sinkKind"], finding["cwe"]) == ("jwt_weak_verify", "CWE-347")

    (tmp_path / "config.py").write_text(f"vuln_app.app.config['SECRET_KEY'] = '{'k' * 32}'\n")
    assert run_taint_scan(extract_app_facts(tmp_path))["findings"] == []


def test_a_bound_query_stays_a_fact_for_effect_ordering(tmp_path: Path):
    (tmp_path / "a.py").write_text("def f(db, x):\n    db.execute('SELECT ?', (x,))\n")
    [sink] = extract_app_facts(tmp_path).rows("external_sinks")
    assert sink["sink_kind"] == "parameterized_query_binding"
