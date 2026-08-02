"""Phase 3 - ERC-6900 / ERC-7579 modular smart-account safety pass.

Modular smart accounts (ERC-6900, ERC-7579) let an account install third-party
*modules* — validators, executors, and hooks — at runtime through
``installModule`` / ``installValidation`` / ``installExecution``, each module
exposing ``onInstall`` / ``onUninstall`` lifecycle hooks and a module-type id.
That plug-in surface adds a family of account-takeover bugs that are cheap to
flag from source:

* an ``installModule`` / ``installValidation`` reachable with no owner /
  ``onlyEntryPointOrSelf`` gate — anyone can install a module and seize the
  account;
* an install that never checks the ``moduleTypeId`` / interface of the module —
  a type confusion where an execution module is installed into a validator slot
  (or vice-versa);
* a validator / hook whose selector routing dispatches to a module without
  verifying the selector maps to a registered validation module, letting an
  execution module bypass validation entirely;
* a module that writes fixed (non-namespaced) storage slots — under ERC-7579 a
  module shares storage with the account and its siblings, so unnamespaced slots
  collide (ERC-7201 namespaced storage avoids this).

Scoped to files that reference the modular-account install / module surface.
Heuristic, folds into triage.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from audit_core.phases.p3_automated_triage.p3_facts import (
    func_bodies as _func_bodies,
)

from ._solparse import line_of as _line_of
from ._solparse import strip_noncode

# ERC-6900 / ERC-7579 modular-account scope markers.
_MODULE_RE = re.compile(
    r"ERC-?6900|ERC-?7579|installModule|uninstallModule|installValidation"
    r"|installExecution|uninstallValidation|onInstall|onUninstall|moduleTypeId"
    r"|ModuleEntity|IValidator\b|IExecutor\b|IModule\b|IHook\b|MODULE_TYPE_")


# Access guard on a privileged install / account entry point.
_INSTALL_GUARD_RE = re.compile(
    r"onlyOwner|onlyEntryPointOrSelf|_onlyEntryPointOrSelf|onlyEntryPoint"
    r"|onlyRole|_checkOwner|_checkRole|hasRole|onlySelf|_onlySelfOrOwner"
    r"|require\s*\([^;{]*msg\.sender|msg\.sender\s*==")
# Module-type / interface check on install.
_TYPE_CHECK_RE = re.compile(
    r"MODULE_TYPE_|isModuleType|supportsInterface|moduleTypeId\s*=="
    r"|==\s*moduleTypeId|_checkModuleType|require\s*\(\s*moduleTypeId"
    r"|type\s*\(\s*I\w+\s*\)\.interfaceId")

# Selector-routed validation dispatch (selector -> module map).
_SELECTOR_ROUTE_RE = re.compile(
    r"(?:validator|module|hook|executor)s?\s*\[\s*(?:msg\.sig|selector|sig\b)")
# A guard that the routed selector maps to a real, correctly-typed module.
_ROUTE_GUARD_RE = re.compile(
    r"!=\s*address\s*\(\s*0\s*\)|require\s*\(|revert\b|isModuleType|moduleTypeId"
    r"|supportsInterface")
_VALIDATION_FN = ("validateUserOp", "validate", "preCheck", "preExecutionHook",
                  "_validateSignature", "isValidSignatureWithSender")

# A contract that IS a module (as opposed to the account installing modules).
_IS_MODULE_RE = re.compile(
    r"function\s+onInstall\b|function\s+onUninstall\b|function\s+isModuleType\b"
    r"|\bis\s+[^{]*\bI(?:Validator|Executor|Hook|Module|ExecutionModule"
    r"|ValidationModule)\b")
# Plain state-variable declarations (fixed low slots). Only meaningful at
# contract-body top level — see `_blank_nested_blocks`. The indentation is
# `[ \t]*`, not `\s*`: `\s` spans newlines, so the leading run walked over the
# blank lines the blanking leaves behind and anchored the finding (and its
# snippet) to one of those instead of the declaration's own line. (#2614)
_STATE_VAR_RE = re.compile(
    r"^[ \t]*(?:mapping\s*\([^)]*\)|uint\d*|int\d*|address|bool|bytes\d*)\s+"
    r"(?:public|private|internal|external\s+)?\s*\w+\s*(?:=|;)",
    re.MULTILINE)

# Blocks whose contents are *not* storage: function / constructor / modifier /
# receive / fallback bodies declare locals, and `struct` / `enum` blocks declare
# members. `_STATE_VAR_RE` is `^\s*`-anchored under re.MULTILINE over the whole
# file, so it matched those too and `unnamespaced-module-storage` fired on a
# module that holds no storage at all — e.g. a stateless ERC-7579 validator
# whose only `uint256 v;` / `address signer;` are members of a `struct Sig` and
# whose `uint256 ok` is a local in `validateUserOp`. Blank these spans before
# searching. (#2614)
_NESTED_BLOCK_RE = re.compile(
    r"\b(?:function\s+\w*|constructor|receive|fallback)\s*\("
    r"|\bmodifier\s+\w+"
    r"|\b(?:struct|enum)\s+\w+")


def _blank_nested_blocks(text: str) -> str:
    """Blank every non-storage brace block, preserving offsets.

    Each `{ ... }` body of a function/constructor/modifier/struct/enum is
    replaced character-for-character with spaces (newlines kept), so the result
    has the same length as *text* and every `line_of` result stays correct —
    what survives is the contract-body top level, where storage actually
    lives. (#2614)
    """
    chars = list(text)
    for m in _NESTED_BLOCK_RE.finditer(text):
        brace = text.find("{", m.end())
        semi = text.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # bodyless declaration (`function f() external;`)
        depth, j = 0, brace
        while j < len(text):
            if text[j] == "{":
                depth += 1
            elif text[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        for k in range(brace, min(j + 1, len(text))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


# Namespaced-storage markers that make a module's storage collision-safe. A bare
# keccak256( is NOT one — role hashes and mapping keys compute keccaks without
# namespacing storage — so require an ERC-7201-shaped marker. (#1069)
_NAMESPACED_RE = re.compile(
    r"erc7201|ERC-?7201|\.slot\s*:?=|StorageSlot|namespace"
    r"|struct\s+\w*Storage\b|custom:storage-location")

_INSTALL_PREFIXES = ("install",)


@dataclass(frozen=True)
class ModularAccountIssue:
    """An ERC-6900 / ERC-7579 modular smart-account exposure."""

    shape: str  # unguarded-module-install | missing-module-type-check
    #             | validator-selector-bypass | unnamespaced-module-storage
    file: str
    line: int
    snippet: str
    rationale: str

    def to_dict(self) -> dict:
        return {
            "shape": self.shape,
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "rationale": self.rationale,
        }


def find_modular_account_issues(
    sources: list[tuple[str, str]],
) -> list[ModularAccountIssue]:
    """Flag ERC-6900 / ERC-7579 modular smart-account hazards."""
    issues: list[ModularAccountIssue] = []
    for path, raw in sources:
        # Strip comments + string literals before matching so a guard / type-check
        # / route-guard / namespace token parked in a comment or string cannot
        # suppress a finding (e.g. a `// require(msg.sender == owner)` note
        # satisfying _INSTALL_GUARD_RE and hiding `unguarded-module-install`, or a
        # commented `supportsInterface` hiding `missing-module-type-check`), and so
        # a `}` inside a string literal cannot truncate a brace-matched function
        # body. strip_noncode blanks each span to same-length spaces, so every
        # offset — and hence the line math below — stays correct. (#1884)
        text = strip_noncode(raw)
        if not _MODULE_RE.search(text):
            continue
        is_module = bool(_IS_MODULE_RE.search(text))

        for name, body, line in _func_bodies(text):
            is_install = name.lower().startswith(_INSTALL_PREFIXES) \
                and name != "installed"

            # 1. install reachable with no owner / self gate.
            if is_install and not _INSTALL_GUARD_RE.search(body):
                issues.append(ModularAccountIssue(
                    "unguarded-module-install", path, line, f"function {name}",
                    f"{name} installs a module with no owner / "
                    "onlyEntryPointOrSelf gate; anyone can install an arbitrary "
                    "validator/executor/hook and seize the account"))

            # 2. install with no moduleTypeId / interface check (type confusion).
            if is_install and not _TYPE_CHECK_RE.search(body):
                issues.append(ModularAccountIssue(
                    "missing-module-type-check", path, line, f"function {name}",
                    f"{name} installs a module without checking its moduleTypeId "
                    "or interface; an execution module can be installed into a "
                    "validator slot (or vice-versa). That is a type confusion that "
                    "bypasses validation"))

            # 3. selector routing that lets an execution module skip validation.
            if name in _VALIDATION_FN and _SELECTOR_ROUTE_RE.search(body) \
                    and not _ROUTE_GUARD_RE.search(body):
                ms = _SELECTOR_ROUTE_RE.search(body)
                assert ms is not None  # guarded by the search() in the if above
                issues.append(ModularAccountIssue(
                    "validator-selector-bypass", path,
                    line + body.count("\n", 0, ms.start()), ms.group(0).strip(),
                    f"{name} routes validation by selector to a module without "
                    "verifying the selector maps to a registered validation "
                    "module; an unregistered or execution-typed selector bypasses "
                    "validation. Check the routed module is set and of the "
                    "validator type"))

        # 4. module with unnamespaced (fixed-slot) storage. Search the
        # contract-body top level only: struct members and function locals are
        # not storage and must not stand in for it. The namespace markers stay
        # searched over the whole text — `.slot :=` lives inside an assembly
        # block that the blanking removes. (#2614)
        if is_module and not _NAMESPACED_RE.search(text):
            m = _STATE_VAR_RE.search(_blank_nested_blocks(text))
            if m:
                issues.append(ModularAccountIssue(
                    "unnamespaced-module-storage", path,
                    _line_of(text, m.start()), m.group(0).strip()[:80],
                    "module writes fixed (non-namespaced) storage slots; under "
                    "ERC-7579 a module shares the account's storage with sibling "
                    "modules, so unnamespaced slots collide. Use ERC-7201 "
                    "namespaced storage"))
    return issues


# -- static-analysis output --------------------------------------------------

from dataclasses import asdict  # noqa: E402
from pathlib import Path  # noqa: E402

from audit_core.models import (  # noqa: E402
    StaticAnalysis,
    StaticAnalysisFinding,
    StaticAnalysisRun,
)

_TAG = "erc6900-7579-modular"
_META = {
    "unguarded-module-install": ("high", "medium"),
    "missing-module-type-check": ("high", "low"),
    "validator-selector-bypass": ("high", "low"),
    "unnamespaced-module-storage": ("medium", "low"),
}


def scan_findings(sources: list[tuple[str, str]]) -> list[StaticAnalysisFinding]:
    out: list[StaticAnalysisFinding] = []
    for issue in find_modular_account_issues(sources):
        sev, conf = _META.get(issue.shape, ("medium", "medium"))
        out.append(StaticAnalysisFinding(
            detector=issue.shape, severity=sev, file=issue.file, line=issue.line,
            description=f"[{_TAG}] {issue.rationale}", confidence=conf))
    return out


def scan_repo(repo: Path) -> list[StaticAnalysisFinding]:
    from audit_core.phases.p1_fingerprinting.fork_delta import gather_sources

    return scan_findings(gather_sources(Path(repo)))


def fold_into_static_analysis(
    existing: dict | None, findings: list[StaticAnalysisFinding],
) -> dict:
    data = dict(existing) if existing else StaticAnalysis().to_dict()
    runs = list(data.get("runs") or [])
    runs.append(asdict(StaticAnalysisRun(
        tool="modular-account-scan", command="audit-core modular-account-scan",
        pathFilters=[], findings=findings)))
    data["runs"] = runs
    return data
