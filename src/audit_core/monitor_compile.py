"""monitor_compile — lower a monitoring pattern to Forta / Defender / Tenderly (p10) (#2114).

An I1 event-pattern (#2110) is only useful if it runs. The on-chain monitoring
backends already exist — Forta detection bots, OpenZeppelin Defender Sentinels,
Tenderly Web3 Actions — so the missing piece is lowering the declarative pattern
to each backend's config, turning "here's the pattern" into "here's the deployable
watcher."

Backends are optional in the ADR-001 sense: **generating** the config never needs
credentials, so ``compile_pattern`` always emits the artifact; *deploying* it is an
ops concern, reflected only by a ``deployable`` flag that checks whether the
backend's env credentials happen to be present. A single :class:`EventMatch` or a
windowed :class:`Aggregate` lowers to the backend's native declarative condition; a
multi-event :class:`Sequence` / :class:`Correlation` needs cross-event state, which
these backends express in an autotask / handler — so we emit a stateful-handler
skeleton alongside the trigger config and record why in ``notes``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

from audit_core.monitor_dsl import (
    Aggregate,
    Correlation,
    EventMatch,
    EventPattern,
    Pattern,
    Sequence,
)

BACKENDS = ("forta", "defender", "tenderly")

# Env var whose presence means "deployment credentials are configured".
_CRED_ENV = {
    "forta": "FORTA_KEY_ID",
    "defender": "DEFENDER_API_KEY",
    "tenderly": "TENDERLY_ACCESS_KEY",
}


@dataclass(frozen=True, slots=True)
class CompiledMonitor:
    """A pattern lowered to one backend's configuration."""

    backend: str
    name: str
    config: dict
    handler: str = ""  # JS skeleton for cross-event / stateful logic (when needed)
    deployable: bool = False
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        d: dict = {
            "backend": self.backend,
            "name": self.name,
            "config": self.config,
            "deployable": self.deployable,
        }
        if self.handler:
            d["handler"] = self.handler
        if self.notes:
            d["notes"] = list(self.notes)
        return d


# ---------------------------------------------------------------------------
# IR walking
# ---------------------------------------------------------------------------


def _event_leaves(node: Pattern) -> list[EventMatch]:
    if isinstance(node, EventMatch):
        return [node]
    if isinstance(node, Sequence):
        out: list[EventMatch] = []
        for s in node.steps:
            out.extend(_event_leaves(s))
        return out
    if isinstance(node, Correlation):
        return _event_leaves(node.body)
    return []  # Aggregate has no EventMatch leaf


def _aggregate_of(node: Pattern) -> Aggregate | None:
    if isinstance(node, Aggregate):
        return node
    if isinstance(node, Correlation):
        return _aggregate_of(node.body)
    return None


def _condition_expr(em: EventMatch) -> str:
    """Render an event's constraints as a backend expression (``&&``-joined)."""
    return " && ".join(str(cst) for cst in em.constraints)


def is_temporal(pattern: EventPattern) -> bool:
    """Whether the pattern needs cross-event state (a sequence / correlation / windowed aggregate)."""
    body = pattern.body
    if isinstance(body, Sequence) and len(body.steps) > 1:
        return True
    if isinstance(body, Correlation):
        return True
    agg = _aggregate_of(body)
    if agg is not None and agg.window is not None:
        return True
    return False


def _correlation_keys(pattern: EventPattern) -> tuple[str, ...]:
    return pattern.body.keys if isinstance(pattern.body, Correlation) else ()


def _window_dict(pattern: EventPattern) -> dict | None:
    body = pattern.body
    inner = body.body if isinstance(body, Correlation) else body
    if isinstance(inner, Sequence) and inner.window is not None:
        return inner.window.to_dict()
    if isinstance(inner, Aggregate) and inner.window is not None:
        return inner.window.to_dict()
    return None


# ---------------------------------------------------------------------------
# Stateful-handler skeleton (shared by all backends for temporal patterns)
# ---------------------------------------------------------------------------


def _handler_skeleton(pattern: EventPattern) -> str:
    events = pattern.event_names()
    keys = _correlation_keys(pattern)
    window = _window_dict(pattern)
    lines = [
        "// Stateful handler: the backends above trigger on the constituent events.",
        "// This correlates them into the pattern and raises the alert.",
        f"// pattern: {pattern.body}",
        "const seen = new Map(); // key -> matched event steps",
        "",
        "function onEvent(ev) {",
        f"  // watch: {', '.join(events)}",
    ]
    if keys:
        key_expr = ' + "|" + '.join(f"ev.args.{k}" for k in keys)
        lines.append(f"  const key = {key_expr};")
    else:
        lines.append("  const key = ev.tx; // no correlation key; group by tx")
    if window:
        lines.append(f"  // enforce window: {window['amount']} {window['unit']}")
    lines.extend([
        "  // TODO: advance the sequence state machine, then:",
        f"  // if (matched) alert({pattern.name!r}, {pattern.severity!r});",
        "}",
    ])
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Per-backend lowering
# ---------------------------------------------------------------------------


def compile_forta(pattern: EventPattern, *, chain_ids: tuple[int, ...] = (1,)) -> CompiledMonitor:
    """Lower to a Forta detection-bot manifest + finding template."""
    events = _event_leaves(pattern.body)
    agg = _aggregate_of(pattern.body)
    triggers = [{"event": em.event, "condition": _condition_expr(em)} for em in events]
    if agg is not None:
        triggers.append({"event": agg.event,
                         "condition": f"{agg.func}({agg.field}) {agg.op} {agg.threshold}"})
    config: dict = {
        "name": pattern.name,
        "description": pattern.description or f"Detects the {pattern.name} pattern.",
        "chainIds": list(chain_ids),
        "version": "0.0.1",
        "finding": {
            "alertId": pattern.name.upper().replace("-", "_"),
            "name": pattern.name,
            "severity": pattern.severity,
            "type": "SUSPICIOUS",
        },
        "triggers": triggers,
    }
    if pattern.provenance:
        config["finding"]["metadata"] = {k: str(v) for k, v in pattern.provenance.items()}
    notes: list[str] = []
    handler = ""
    if is_temporal(pattern):
        handler = _handler_skeleton(pattern)
        notes.append("multi-event pattern, correlate in handleTransaction/handleBlock")
    return CompiledMonitor("forta", pattern.name, config, handler,
                           _creds_present("forta"), tuple(notes))


def compile_defender(
    pattern: EventPattern, *, network: str = "mainnet", addresses: tuple[str, ...] = ()
) -> CompiledMonitor:
    """Lower to an OpenZeppelin Defender Sentinel config."""
    events = _event_leaves(pattern.body)
    event_conditions = [
        {"eventSignature": em.event, "expression": _condition_expr(em) or None}
        for em in events
    ]
    config: dict = {
        "type": "BLOCK",
        "name": pattern.name,
        "network": network,
        "addresses": list(addresses),
        "confirmLevel": 1,
        "eventConditions": event_conditions,
        "alertThreshold": {"amount": 1, "windowSeconds": _window_seconds(pattern)},
        "notificationChannels": [],
    }
    agg = _aggregate_of(pattern.body)
    if agg is not None:
        config["eventConditions"].append(
            {"eventSignature": agg.event, "expression": f"{agg.func}({agg.field}) {agg.op} {agg.threshold}"}
        )
    notes: list[str] = []
    handler = ""
    if is_temporal(pattern):
        config["autotaskCondition"] = True
        handler = _handler_skeleton(pattern)
        notes.append("sequence/correlation not natively expressible, use an "
                     "autotaskCondition handler")
    if pattern.provenance:
        config["metadata"] = {k: str(v) for k, v in pattern.provenance.items()}
    return CompiledMonitor("defender", pattern.name, config, handler,
                           _creds_present("defender"), tuple(notes))


def compile_tenderly(pattern: EventPattern, *, network: str = "1") -> CompiledMonitor:
    """Lower to a Tenderly Web3 Action spec."""
    events = _event_leaves(pattern.body)
    filters = [
        {"network": network, "eventEmitted": em.event, "expression": _condition_expr(em) or None}
        for em in events
    ]
    config: dict = {
        "action": {
            "name": pattern.name,
            "description": pattern.description or f"Detects the {pattern.name} pattern.",
            "trigger": {
                "type": "transaction",
                "transaction": {"status": ["mined"], "filters": filters},
            },
            "execution": {"function": _js_ident(pattern.name)},
        },
        "severity": pattern.severity,
    }
    agg = _aggregate_of(pattern.body)
    if agg is not None:
        config["action"]["trigger"]["transaction"]["filters"].append(
            {"network": network, "eventEmitted": agg.event,
             "expression": f"{agg.func}({agg.field}) {agg.op} {agg.threshold}"}
        )
    notes: list[str] = []
    handler = ""
    if is_temporal(pattern):
        handler = _handler_skeleton(pattern)
        notes.append("temporal correlation runs in the Web3 Action function")
    if pattern.provenance:
        config["provenance"] = {k: str(v) for k, v in pattern.provenance.items()}
    return CompiledMonitor("tenderly", pattern.name, config, handler,
                           _creds_present("tenderly"), tuple(notes))


_COMPILERS = {"forta": compile_forta, "defender": compile_defender, "tenderly": compile_tenderly}


def compile_pattern(pattern: EventPattern, backend: str, **kwargs: object) -> CompiledMonitor:
    """Lower *pattern* to *backend* (``forta`` | ``defender`` | ``tenderly``)."""
    b = backend.lower()
    if b not in _COMPILERS:
        raise ValueError(f"unknown backend {backend!r} (expected one of {BACKENDS})")
    return _COMPILERS[b](pattern, **kwargs)  # type: ignore[operator]


def compile_all(patterns: list[EventPattern], backend: str = "forta") -> dict:
    """Compile a list of patterns to *backend* — the p10 producer artifact shape."""
    compiled = [compile_pattern(p, backend) for p in patterns]
    return {
        "backend": backend,
        "monitors": [m.to_dict() for m in compiled],
        "summary": {
            "count": len(compiled),
            "deployable": sum(1 for m in compiled if m.deployable),
            "stateful": sum(1 for m in compiled if m.handler),
        },
    }


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def credential_env(backend: str) -> str:
    """The env var whose presence means *backend* can be deployed to.

    Public because the p10 orchestrator has to *name* the variable an operator
    must set; a bare ``deployable: false`` says a config cannot be deployed and
    not what to do about it. (#3367)
    """
    return _CRED_ENV.get(backend.lower(), "")


def is_deployable(backend: str) -> bool:
    """Whether *backend*'s deployment credentials are set in this environment."""
    return _creds_present(backend.lower())


def _creds_present(backend: str) -> bool:
    return bool(os.environ.get(_CRED_ENV.get(backend, "")))


def _window_seconds(pattern: EventPattern) -> int:
    w = _window_dict(pattern)
    if w is None:
        return 0
    return w["amount"] * (12 if w["unit"] == "blocks" else 1)  # ~12s/block heuristic


def _js_ident(name: str) -> str:
    import re
    ident = re.sub(r"\W+", "_", name).strip("_")
    return ident or "handler"
