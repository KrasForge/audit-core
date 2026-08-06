"""model_extract — protocol → TLA⁺ / Alloy transition-system model with an adversary (#2102).

Every current analysis reasons about *code*; nothing model-checks the *protocol*
across transaction interleavings. Model checking needs an abstract model — state
variables, actions (= public functions), and an **adversary action** (reorder /
insert transactions, move the oracle within bounds, take a flash loan) — and the
p2 threat model, ``spec_reconstruction`` and ``expected_policies`` already seed
all three.

This is H1 of the temporal-logic track (#2099): a **generator** that emits a TLA⁺
(PlusCal-free, plain-TLA action style) or Alloy skeleton from the threat-model
artifacts, parameterized by an adversary. It is pure text generation — no
toolchain — so the model is always produced; H2 (#2108) runs a checker on it when
one is present, degrading with a reason otherwise.

The complement to :mod:`audit_core.modelcheck.scaffold` (which emits *Quint* from a
reconstructed state machine): this targets the TLA⁺/Alloy family and, crucially,
bakes the adversary into ``Next`` so the checker explores adversarial interleavings.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


def _ident(name: str) -> str:
    """A TLA⁺/Alloy-safe identifier from an arbitrary label."""
    ident = re.sub(r"\W+", "_", name.strip()).strip("_")
    if not ident:
        ident = "x"
    if ident[0].isdigit():
        ident = "v_" + ident
    return ident


@dataclass(frozen=True, slots=True)
class StateVar:
    """A model state variable with its abstract type and initial value."""

    name: str
    typ: str = "Int"  # Int | Bool | Str | Set
    init: str = "0"


@dataclass(frozen=True, slots=True)
class Action:
    """A protocol action (usually a public function) as a guarded state transition.

    ``effect`` holds primed-assignment strings (``"balance' = balance + amount"``);
    the variables they assign are the *changed* set, and everything else is left
    ``UNCHANGED`` — computed by the renderer so a partial model still type-checks.
    """

    name: str
    params: tuple[str, ...] = ()
    guard: str = "TRUE"
    effect: tuple[str, ...] = ()

    def changed_vars(self) -> frozenset[str]:
        out: set[str] = set()
        for e in self.effect:
            m = re.match(r"\s*(\w+)\s*'", e)
            if m:
                out.add(m.group(1))
        return frozenset(out)


@dataclass(frozen=True, slots=True)
class Adversary:
    """The parameterized adversary folded into ``Next``.

    Each capability the target actually exposes becomes an adversary move the
    checker may interleave with honest actions. Off by default — the p2 threat
    model turns on the ones the target's surface warrants.
    """

    reorder: bool = True  # honest actions already interleave via disjunctive Next
    oracle_var: str | None = None  # move a price within ±bound
    oracle_bound: int = 10
    flash_loan_var: str | None = None  # transiently inflate a balance then repay
    inject_var: str | None = None  # adversary can set a var to any value in range
    inject_range: tuple[int, int] = (0, 1_000_000)

    def any_move(self) -> bool:
        return any((self.oracle_var, self.flash_loan_var, self.inject_var))


@dataclass(frozen=True, slots=True)
class ProtocolModel:
    """An abstract transition system: state, honest actions, and an adversary."""

    name: str
    state_vars: tuple[StateVar, ...] = ()
    actions: tuple[Action, ...] = ()
    adversary: Adversary = field(default_factory=Adversary)
    max_amount: int = 100

    # -- helpers -----------------------------------------------------------
    def var_names(self) -> list[str]:
        return [_ident(v.name) for v in self.state_vars]

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "stateVars": [{"name": v.name, "type": v.typ, "init": v.init} for v in self.state_vars],
            "actions": [
                {"name": a.name, "params": list(a.params), "guard": a.guard, "effect": list(a.effect)}
                for a in self.actions
            ],
            "adversary": {
                "oracleVar": self.adversary.oracle_var,
                "oracleBound": self.adversary.oracle_bound,
                "flashLoanVar": self.adversary.flash_loan_var,
                "injectVar": self.adversary.inject_var,
            },
        }

    # -- TLA⁺ --------------------------------------------------------------
    def to_tla(self) -> str:
        return render_tla(self)

    # -- Alloy -------------------------------------------------------------
    def to_alloy(self) -> str:
        return render_alloy(self)


# ---------------------------------------------------------------------------
# TLA⁺ rendering
# ---------------------------------------------------------------------------

def _unchanged(all_vars: list[str], changed: frozenset[str]) -> str:
    rest = [v for v in all_vars if v not in changed]
    if not rest:
        return ""
    if len(rest) == 1:
        return f"UNCHANGED {rest[0]}"
    return "UNCHANGED <<" + ", ".join(rest) + ">>"


def _tla_init_value(v: StateVar) -> str:
    if v.typ == "Bool":
        return "FALSE" if v.init in ("", "0", "false", "FALSE") else "TRUE"
    if v.typ == "Str":
        return f'"{v.init}"'
    return v.init or "0"


def render_tla(model: ProtocolModel) -> str:
    """Render *model* as a plain-TLA⁺ module (action style, no PlusCal)."""
    mod = _ident(model.name) or "Protocol"
    all_vars = model.var_names()
    adv = model.adversary
    # The adversary may reference a var not otherwise declared (e.g. an oracle).
    for extra in (adv.oracle_var, adv.flash_loan_var, adv.inject_var):
        if extra and _ident(extra) not in all_vars:
            all_vars.append(_ident(extra))

    L: list[str] = [f"---- MODULE {mod} ----", "EXTENDS Integers, Sequences, TLC", ""]
    if all_vars:
        L.append("VARIABLES " + ", ".join(all_vars))
        L.append(f"vars == <<{', '.join(all_vars)}>>")
    L.append("")
    L.append(f"MaxAmount == {model.max_amount}")
    L.append("")

    # Init
    init_lines = [f"    /\\ {_ident(v.name)} = {_tla_init_value(v)}" for v in model.state_vars]
    for extra, default in ((adv.oracle_var, str(adv.oracle_bound * 10)),
                           (adv.flash_loan_var, "0"), (adv.inject_var, "0")):
        if extra and _ident(extra) not in [_ident(v.name) for v in model.state_vars]:
            init_lines.append(f"    /\\ {_ident(extra)} = {default}")
    L.append("Init ==")
    L.extend(init_lines or ["    /\\ TRUE"])
    L.append("")

    # Honest actions
    action_names: list[str] = []
    for a in model.actions:
        name = _ident(a.name)
        action_names.append(name)
        params = ", ".join(_ident(p) for p in a.params)
        head = f"{name}({params})" if params else name
        L.append(f"{head} ==")
        L.append(f"    /\\ {a.guard or 'TRUE'}")
        for e in a.effect:
            L.append(f"    /\\ {e}")
        unch = _unchanged(all_vars, a.changed_vars())
        if unch:
            L.append(f"    /\\ {unch}")
        L.append("")

    # Adversary
    adv_name = None
    if adv.any_move():
        adv_name = "Adversary"
        L.append("Adversary ==")
        disj: list[str] = []
        if adv.oracle_var:
            ov = _ident(adv.oracle_var)
            disj.append(
                f"    \\/ /\\ {ov}' \\in ({ov} - {adv.oracle_bound}) .. ({ov} + {adv.oracle_bound})\n"
                f"       /\\ {_unchanged(all_vars, frozenset({ov}))}"
            )
        if adv.flash_loan_var:
            fv = _ident(adv.flash_loan_var)
            disj.append(
                f"    \\/ /\\ {fv}' \\in 0 .. MaxAmount  \\* transient flash-loan inflation\n"
                f"       /\\ {_unchanged(all_vars, frozenset({fv}))}"
            )
        if adv.inject_var:
            iv = _ident(adv.inject_var)
            lo, hi = adv.inject_range
            disj.append(
                f"    \\/ /\\ {iv}' \\in {lo} .. {hi}\n"
                f"       /\\ {_unchanged(all_vars, frozenset({iv}))}"
            )
        L.append("\n".join(disj))
        L.append("")

    # Next
    L.append("Next ==")
    next_disj: list[str] = []
    for a in model.actions:
        name = _ident(a.name)
        if a.params:
            binders = " , ".join(f"{_ident(p)} \\in 0 .. MaxAmount" for p in a.params)
            args = ", ".join(_ident(p) for p in a.params)
            next_disj.append(f"    \\/ \\E {binders} : {name}({args})")
        else:
            next_disj.append(f"    \\/ {name}")
    if adv_name:
        next_disj.append(f"    \\/ {adv_name}")
    if not next_disj:
        next_disj.append("    \\/ UNCHANGED vars")
    L.extend(next_disj)
    L.append("")

    # Spec
    if all_vars:
        L.append("Spec == Init /\\ [][Next]_vars")
    else:
        L.append("Spec == Init /\\ [][Next]_<<>>")
    L.append("")
    L.append("====")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# Alloy rendering (skeleton)
# ---------------------------------------------------------------------------

def _alloy_type(typ: str) -> str:
    return {"Int": "Int", "Bool": "Bool", "Str": "Int", "Set": "set Int"}.get(typ, "Int")


def render_alloy(model: ProtocolModel) -> str:
    """Render *model* as an Alloy skeleton using ``util/ordering`` over ``State``."""
    mod = _ident(model.name) or "Protocol"
    L: list[str] = [
        f"module {mod}",
        "open util/ordering[State] as ord",
        "",
        "sig State {",
    ]
    fields = [f"  {_ident(v.name)}: one {_alloy_type(v.typ)}" for v in model.state_vars]
    adv = model.adversary
    for extra in (adv.oracle_var, adv.flash_loan_var, adv.inject_var):
        if extra and _ident(extra) not in [_ident(v.name) for v in model.state_vars]:
            fields.append(f"  {_ident(extra)}: one Int")
    L.append(",\n".join(fields) if fields else "  // no state fields")
    L.append("}")
    L.append("")
    # init
    L.append("pred init[s: State] {")
    for v in model.state_vars:
        val = "0" if v.typ != "Bool" else "False"
        L.append(f"  s.{_ident(v.name)} = {val}")
    L.append("}")
    L.append("")
    # per-action transition predicate
    for a in model.actions:
        L.append(f"pred {_ident(a.name)}[s, s': State] {{")
        L.append(f"  // guard: {a.guard}")
        for e in a.effect:
            L.append(f"  // effect: {e}")
        L.append("  // TODO: relate s and s' fields")
        L.append("}")
        L.append("")
    if adv.any_move():
        L.append("pred adversary[s, s': State] {")
        if adv.oracle_var:
            ov = _ident(adv.oracle_var)
            L.append(f"  // move oracle within ±{adv.oracle_bound}")
            L.append(f"  s'.{ov} >= minus[s.{ov}, {adv.oracle_bound}]")
            L.append(f"  s'.{ov} <= plus[s.{ov}, {adv.oracle_bound}]")
        L.append("  // TODO: flash-loan / injection moves")
        L.append("}")
        L.append("")
    # trace fact
    action_preds = [_ident(a.name) for a in model.actions]
    if adv.any_move():
        action_preds.append("adversary")
    L.append("fact traces {")
    L.append("  init[ord/first]")
    L.append("  all s: State - ord/last | let s' = ord/next[s] |")
    if action_preds:
        L.append("    " + " or ".join(f"{p}[s, s']" for p in action_preds))
    else:
        L.append("    s = s'")
    L.append("}")
    L.append("")
    L.append("// check a_property { ... } for 10 State")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------------------
# Extraction from p2 artifacts
# ---------------------------------------------------------------------------

# Signatures whose presence marks a mutating action (skip pure view/pure fns).
_VIEW_RE = re.compile(r"\bview\b|\bpure\b|\bconstant\b")


def actions_from_abi(functions: list[dict]) -> list[Action]:
    """Public/external mutating functions → model actions.

    Accepts ABI-ish dicts (``{name, stateMutability|mutability, inputs}``) or the
    fingerprint ``skeleton`` shape (``{signature, visibility, mutability}``).
    View/pure functions don't change state and are dropped.
    """
    out: list[Action] = []
    for fn in functions:
        name = str(fn.get("name") or "")
        if not name and fn.get("signature"):
            name = str(fn["signature"]).split("(", 1)[0].strip()
        if not name:
            continue
        mut = str(fn.get("stateMutability") or fn.get("mutability") or "")
        if _VIEW_RE.search(mut):
            continue
        vis = str(fn.get("visibility") or "public")
        if vis in ("private", "internal"):
            continue
        params: list[str] = []
        for i, inp in enumerate(fn.get("inputs") or []):
            pname = str(inp.get("name") or f"arg{i}") if isinstance(inp, dict) else str(inp)
            params.append(pname or f"arg{i}")
        # A caller that knows what the function *does* may say so. Dropping the
        # guard and effect here is what made every extracted action a labelled
        # no-op — `guard: "TRUE"`, `effect: []` — so no action could be disabled
        # and none could move a state variable, and every property held
        # vacuously. (#3408)
        effect = tuple(str(e) for e in (fn.get("effect") or []) if str(e))
        out.append(Action(
            name=name, params=tuple(params),
            guard=str(fn.get("guard") or "TRUE"),
            effect=effect,
        ))
    return out


def adversary_from_threat(threat: dict) -> Adversary:
    """Derive the adversary capabilities from a p2 threat / fingerprint artifact.

    Turns on the oracle move when the target reads a price, flash-loan inflation
    when it holds a pooled balance, and injection when an untrusted input flows to
    a state var — read from common threat-model keys, all optional.
    """
    text = " ".join(str(v).lower() for v in _flatten_strings(threat))
    oracle_var = None
    if "oracle" in text or "price" in text:
        oracle_var = str(threat.get("oracleVar") or "price")
    flash = None
    if "flash" in text or "flashloan" in text or "flash loan" in text or "balance" in text:
        flash = str(threat.get("balanceVar") or "balance")
    return Adversary(oracle_var=oracle_var, flash_loan_var=flash)


def _flatten_strings(obj: object) -> list[str]:
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            out.extend(_flatten_strings(v))
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            out.extend(_flatten_strings(v))
    elif isinstance(obj, str):
        out.append(obj)
    return out


def model_from_artifacts(
    name: str,
    *,
    state_vars: list[StateVar] | None = None,
    functions: list[dict] | None = None,
    threat: dict | None = None,
    max_amount: int = 100,
) -> ProtocolModel:
    """Assemble a :class:`ProtocolModel` from the p2 recon artifacts.

    ``functions`` become honest actions; ``threat`` parameterizes the adversary;
    ``state_vars`` (from invariants / spec reconstruction) become the model state.
    Any subset may be omitted — the result is still a runnable skeleton.
    """
    actions = actions_from_abi(functions or [])
    adversary = adversary_from_threat(threat or {})
    svars = tuple(state_vars or [])
    # Ensure adversary-referenced vars appear in the declared state where sensible.
    return ProtocolModel(
        name=name,
        state_vars=svars,
        actions=tuple(actions),
        adversary=adversary,
        max_amount=max_amount,
    )


def render(model: ProtocolModel, dialect: str = "tla") -> str:
    """Render *model* in ``"tla"`` (default) or ``"alloy"``."""
    d = dialect.lower()
    if d in ("tla", "tla+", "tlaplus"):
        return model.to_tla()
    if d == "alloy":
        return model.to_alloy()
    raise ValueError(f"unknown dialect: {dialect!r} (expected 'tla' or 'alloy')")
