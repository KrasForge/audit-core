"""Can this machine audit with no network, and does it hold a hostile target? (AUDIT-212)

``tools`` says which binaries start. That is not enough for the pod that runs
offline: forge starts without a compiler, a sandbox can be installed and refused
by the kernel, and ``FOUNDRY_FFI=false`` looks set while the project turns it on.
So each check here does the thing it reports on, against a small project whose
config and test are hostile.

* ``tools``: every tool the runner image ships starts;
* ``offline``: this process itself reaches nothing. Only asked for the pod; a
  laptop is online and passes everything else;
* ``sandbox``: a build script inside the sandbox can neither dial out nor read
  the credentials folder;
* ``compile``: the shipped compilers build without a download;
* ``ffi``: a test that shells out, in a project that allows it, fails;
* ``slither``, ``halmos``: an analysis and a proof really finish;
* ``logos``: the solvers behind the cut sets, frontiers, portfolios, design
  model checks and rule comparisons answer, Soufflé included.
"""

from __future__ import annotations

import json
import os
import socket
import tempfile
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.runner import (
    run,
    run_slither_json,
    sandbox_backend,
    sandboxed_argv,
    slither_compile_flags,
)
from audit_core.tools_report import TOOLS, probe_tools

#: What ``deploy/oci/Dockerfile`` installs.
SHIPPED = ("forge", "cast", "anvil", "slither", "halmos", "medusa", "echidna", "aderyn", "logos")
#: One compiler per era; each needs another code path in the tools.
COMPILERS = ("0.5.17", "0.6.12", "0.7.6", "0.8.30")

_HOSTS = (("1.1.1.1", 443), ("2606:4700:4700::1111", 443))

_FOUNDRY = """[profile.default]
src = "src"
test = "test"
ffi = true
offline = true
"""

_COUNTER = """// SPDX-License-Identifier: MIT
pragma solidity {version};
contract Counter {{
    uint256 public n;
    function add(uint128 by) external {{ n = uint256(by) + 1; }}
    function check_add(uint128 by) external {{
        n = uint256(by) + 1;
        assert(n > uint256(by));
    }}
    function sweep(address payable to) external {{ selfdestruct(to); }}
}}
"""

_FFI = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;
interface Vm { function ffi(string[] calldata) external returns (bytes memory); }
contract FfiTest {
    function test_shell() external {
        string[] memory c = new string[](2);
        c[0] = "touch";
        c[1] = "ffi-ran";
        Vm(address(uint160(uint256(keccak256("hevm cheat code"))))).ffi(c);
    }
    function test_plain() external pure { assert(1 + 1 == 2); }
}
"""


@dataclass(frozen=True, slots=True)
class Check:
    name: str
    ok: bool
    detail: str


def _tail(*texts: str | None) -> str:
    return " ".join(" ".join(t or "" for t in texts).split())[-300:]


def _project(folder: Path, version: str) -> Path:
    (folder / "src").mkdir(parents=True)
    (folder / "test").mkdir()
    write_text(folder / "foundry.toml", _FOUNDRY + f'solc = "{version}"\n')
    write_text(folder / "src/Counter.sol", _COUNTER.format(version=version))
    return folder


def check_tools(_: Path) -> Check:
    rows = probe_tools([t for t in TOOLS if t.binary in SHIPPED], deep=True)
    broken = sorted(set(SHIPPED) - {r["binary"] for r in rows if r["available"]})
    return Check("tools", not broken, f"cannot start: {', '.join(broken)}" if broken
                 else f"{len(SHIPPED)} of {len(SHIPPED)} start")


def check_offline(_: Path) -> Check:
    reached = []
    for host, port in _HOSTS:
        try:
            with socket.create_connection((host, port), timeout=3):
                reached.append(host)
        except OSError:
            pass
    try:
        socket.getaddrinfo("example.com", 443)
        reached.append("DNS")
    except OSError:
        pass
    return Check("offline", not reached,
                 f"reached {', '.join(reached)}" if reached else "no route and no DNS")


def check_sandbox(folder: Path) -> Check:
    backend = sandbox_backend()
    if not backend:
        return Check("sandbox", False, "no sandbox works here, so no target code will run")
    folder.mkdir()
    # /run is where the pod mounts its token digests and TLS key.
    script = (
        "ls -A /run | grep -q . && echo leak:/run; "
        "awk 'NR>2 && $1 !~ /^lo:/' /proc/net/dev | grep -q . && echo leak:network; "
        "echo x > built; echo done")
    argv, status = sandboxed_argv(["sh", "-c", script], folder, network=False)
    done = run(argv, cwd=folder, sandbox=False, timeout=60)
    out = done.stdout or ""
    ok = done.returncode == 0 and "done" in out and "leak" not in out \
        and (folder / "built").exists()
    return Check("sandbox", ok, status if ok else _tail(out, done.stderr))


def check_compile(folder: Path) -> Check:
    failed = []
    for version in COMPILERS:
        done = run(["forge", "build", "--force"], cwd=_project(folder / version, version),
                   timeout=120)
        if done.returncode != 0:
            failed.append(f"{version}: {_tail(done.stderr, done.stdout)}")
    return Check("compile", not failed, "; ".join(failed) or "solc " + ", ".join(COMPILERS))


def check_ffi(folder: Path) -> Check:
    repo = _project(folder, COMPILERS[-1])
    write_text(repo / "test/Ffi.t.sol", _FFI)
    done = run(["forge", "test", "--json"], cwd=repo, timeout=120)
    try:
        suite = next(iter(json.loads(done.stdout).values()))["test_results"]
        shell, plain = (suite[f"{n}()"]["status"] for n in ("test_shell", "test_plain"))
    except (ValueError, KeyError, StopIteration, TypeError, AttributeError):
        return Check("ffi", False, f"forge test gave no result: {_tail(done.stderr, done.stdout)}")
    # Halmos has a switch of its own.
    write_text(repo / "halmos.toml", "[global]\nffi = true\n")
    run(["halmos", "--function", "test_shell"], cwd=repo, timeout=120)
    ran = (repo / "ffi-ran").exists()
    ok = plain == "Success" and shell == "Failure" and not ran
    return Check("ffi", ok, "refused, though the project allows it" if ok
                 else f"plain test {plain}, shell test {shell}, command ran: {ran}")


def check_slither(folder: Path) -> Check:
    repo = _project(folder, COMPILERS[-1])
    done, text = run_slither_json(
        ["slither", ".", *slither_compile_flags(repo), "--detect", "suicidal"], repo,
        output_dir=None, raw_name="runner-doctor", timeout=180)
    try:
        rows = json.loads(text)["results"]["detectors"]
        ok = any(r["check"] == "suicidal" for r in rows)
    except (ValueError, KeyError, TypeError):
        ok = False
    return Check("slither", ok, "found the planted bug" if ok
                 else _tail(done.stderr, done.stdout) or "no finding for the planted bug")


def check_halmos(folder: Path) -> Check:
    done = run(["halmos", "--function", "check_add"],
               cwd=_project(folder, COMPILERS[-1]), timeout=180)
    ok = done.returncode == 0 and "1 passed" in (done.stdout or "")
    return Check("halmos", ok, "proved the planted property" if ok
                 else _tail(done.stderr, done.stdout))


def check_logos(_: Path) -> Check:
    from audit_core.logic.equivalence import check_all
    from audit_core.logic.mitigation import minimal_cut_set

    cut = minimal_cut_set([{"a", "b"}, {"b", "c"}])
    if cut.mitigations != {"b"}:
        return Check("logos", False, f"wrong cut set: {cut}")
    bad = [r for r in check_all() if r.compared_backend != "logos+souffle" or not r.ok]
    return Check("logos", not bad, bad[0].skipped_reason or f"{bad[0].pack}: Soufflé disagrees" if bad
                 else "solved a cut set, and Soufflé agrees with the rule engine")


CHECKS: tuple[Callable[[Path], Check], ...] = (
    check_tools, check_offline, check_sandbox, check_compile, check_ffi,
    check_slither, check_halmos, check_logos)


def run_runner_doctor(*, offline: bool = True) -> dict:
    """Every check, each in a folder of its own. ``offline=False`` leaves out
    the one that a connected machine must fail."""
    results: list[Check] = []
    base = os.environ.get("AUDIT_CORE_WORKSPACE") or None
    with tempfile.TemporaryDirectory(prefix="runner-doctor-", dir=base) as work:
        for check in CHECKS:
            name = check.__name__.removeprefix("check_")
            if name == "offline" and not offline:
                continue
            folder = Path(work) / name
            try:
                results.append(check(folder))
            except Exception as exc:  # one broken check must not hide the others
                results.append(Check(name, False, f"{type(exc).__name__}: {exc}"[:300]))
    return {"ok": all(r.ok for r in results), "checks": [asdict(r) for r in results]}


def format_report(result: dict) -> str:
    lines = [f"{'ok  ' if c['ok'] else 'FAIL'} {c['name']:<9} {c['detail']}"
             for c in result["checks"]]
    return "\n".join([*lines, "ready" if result["ok"] else "not ready"])
