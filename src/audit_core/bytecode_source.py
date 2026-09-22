"""Where a deployed contract's runtime bytecode comes from. (#3644)

p3's bytecode passes could only ever see locally-built artifacts. Their scope
reader iterated ``scope.chains[].addresses`` as a list of dicts carrying an
inline ``bytecode`` key, and **nothing in the pipeline writes that shape**: the
canonical ``scope.json`` template ships ``addresses: {}``, and every other
reader in the tree treats it as a ``{name: address}`` dict. The practical effect
was that on a deployed-target engagement with no local build, p3 collected zero
bytecode targets and every one of its bytecode tools no-opped — on exactly the
engagement those tools exist for.

p1 already had the fetch (``bytecode_arch_viz.fetch_bytecode``: ``cast code``
plus ``AUDIT_CORE_RPC_*``). This is that capability lifted out so p0, p1 and p3
share one resolver, one address-shape reader, and one on-disk cache. The cache
matters beyond speed: a composability graph asks for the same neighbour from
several passes, and re-fetching over RPC each time is both slow and, on a rate-
limited endpoint, a source of spurious "no bytecode" answers that read as "this
address has no code".
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from audit_core.runner import run, which

#: A 20-byte hex address.
ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

#: Where fetched bytecode is cached, relative to the audit output root.
CACHE_DIR = "_bytecode-cache"


def is_address(value: object) -> bool:
    """Whether *value* is a well-formed 20-byte hex address."""
    return isinstance(value, str) and bool(ADDRESS_RE.match(value))


def numeric_chain_id(value: object) -> int | None:
    """*value* as an EVM chain id, or ``None`` when it is not one.

    ``scope.chains[].chainId`` is not always a number, and legitimately so. A
    dual-VM engagement — an EVM<->Tron bridge, say — has to name its non-EVM
    side in the same list, and that side has no EVM chain id to give: p0
    records what the chain actually uses (``"network_id 1 (TVM)"``). The same
    goes for a Solana / Cosmos / TON entry a multi-VM scope carries.

    This used to be a bare ``int()`` over every entry, so one such chain raised
    ``ValueError`` out of the shared address selector and took the whole
    bytecode pass with it: exit 1, no artifact, no ``skippedReason``, before a
    single EVM bytecode was collected. A chain id this module cannot read is a
    chain to SKIP, with a reason, not a reason to sink the phase. (#3801)

    ``None`` and 0 stay distinct on purpose. 0 is "no chain id given", which
    the fetch path treats as "use the default RPC"; ``None`` is "this is not an
    EVM chain", where reaching for the default RPC would query the wrong chain
    entirely and report the resulting empty ``eth_getCode`` as "this address
    holds no code".
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value.is_integer() else None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return 0
        try:
            # base 0 so an `eth_chainId`-style "0x753" reads as 1875 rather
            # than as a non-EVM chain.
            return int(text, 0) if text.lower().startswith(("0x", "-0x")) else int(text)
        except ValueError:
            return None
    if value is None:
        return 0
    return None


def unresolved_chains(scope: object) -> list[dict]:
    """Scope chains this module cannot address, as ``{name, chainId, reason}``.

    The companion to :func:`scope_addresses`, which drops these entries. The
    drop has to be *sayable*: a bridge audit whose Tron side is silently absent
    from a bytecode pass reads exactly like a bridge with no Tron side.
    """
    if not isinstance(scope, dict):
        return []
    out: list[dict] = []
    for chain in scope.get("chains") or []:
        if not isinstance(chain, dict):
            continue
        raw = chain.get("chainId") if chain.get("chainId") is not None else chain.get("id")
        if numeric_chain_id(raw) is not None:
            continue
        name = str(chain.get("name") or "(unnamed)")
        out.append({
            "name": name,
            "chainId": str(raw),
            "reason": (
                f'Skipped chain "{name}". Its chainId "{raw}" is not an EVM '
                f"chain id, so this pass cannot fetch bytecode for it. The EVM "
                f"chains in scope still ran."
            ),
        })
    return out


def scope_addresses(scope: object) -> list[dict]:
    """Every deployed address named in *scope*, as ``{name, address, chainId}``.

    Tolerant of all three shapes seen in the wild, because the writers and the
    readers disagreed and a reader that accepts only one of them silently sees
    nothing:

    * ``{name: address}`` — the canonical ``ChainEntry.addresses`` form
    * ``[address, ...]`` — a bare list
    * ``[{address, chainId, name?, bytecode?}, ...]`` — the shape p3's own
      reader assumed and nothing produced

    An entry with neither a parseable address nor an inline ``bytecode`` is
    dropped: a placeholder like ``{"vault": ""}`` is common in a partly-filled
    scope, and handing it downstream produces a fetch that fails for a reason
    that has nothing to do with the chain. An entry that DOES carry inline
    bytecode is kept whatever its address looks like, because the address is
    only needed in order to fetch and there is nothing left to fetch.

    A chain whose id is not an EVM chain id is skipped rather than raised on;
    :func:`unresolved_chains` names each one and why. (#3801)
    """
    if not isinstance(scope, dict):
        return []
    out: list[dict] = []

    def _collect(addrs: object, chain_id: int) -> None:
        if isinstance(addrs, dict):
            pairs: list[tuple[str, object]] = list(addrs.items())
        elif isinstance(addrs, (list, tuple)):
            pairs = [("", a) for a in addrs]
        else:
            return
        for name, addr in pairs:
            if isinstance(addr, str):
                out.append({"name": name or addr, "address": addr,
                            "chainId": chain_id, "bytecode": ""})
            elif isinstance(addr, dict):
                # A per-address chainId overrides the chain's, but only when it
                # is an EVM one: an unreadable id here falls back to the chain
                # rather than raising.
                own = numeric_chain_id(addr.get("chainId"))
                out.append({
                    "name": str(addr.get("name") or name
                                or addr.get("address") or ""),
                    "address": str(addr.get("address") or ""),
                    "chainId": own or chain_id or 0,
                    "bytecode": str(addr.get("bytecode") or ""),
                })

    for chain in scope.get("chains") or []:
        if not isinstance(chain, dict):
            continue
        raw = chain.get("chainId") if chain.get("chainId") is not None else chain.get("id")
        cid = numeric_chain_id(raw)
        if cid is None:
            # Not an EVM chain. `unresolved_chains` carries the reason to the
            # caller's notes; dropping it here keeps the pass alive. (#3801)
            continue
        _collect(chain.get("addresses"), cid)
    target = scope.get("target")
    if isinstance(target, dict):
        _collect(target.get("addresses"), numeric_chain_id(target.get("chainId")) or 0)
    return [row for row in out
            if is_address(row["address"]) or row["bytecode"]]


def rpc_url(chain_id: int) -> str:
    """An RPC URL for *chain_id* from the environment, or ``""``."""
    for var in (f"AUDIT_CORE_RPC_{chain_id}", "AUDIT_CORE_RPC_URL",
                "ETH_RPC_URL"):
        url = os.environ.get(var, "").strip()
        if url:
            return url
    return ""


def cache_path(output_dir: Path | None, address: str, chain_id: int) -> Path | None:
    """Where *address*'s runtime code is cached, or ``None`` with no output dir."""
    if output_dir is None:
        return None
    return Path(output_dir) / CACHE_DIR / f"{chain_id}-{address.lower()}.hex"


def resolve_bytecode(
    address: str,
    chain_id: int = 0,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> str:
    """*address*'s runtime bytecode as a hex string, or ``""``.

    Reads the on-disk cache first, then ``cast code``. Returns ``""`` rather
    than raising for every failure mode — no `cast`, no RPC, an address with no
    code — because a bytecode-acquisition failure must degrade a pass, never
    sink a phase. The CALLER is responsible for saying which of those happened;
    :func:`acquisition_note` builds that sentence.
    """
    if not is_address(address):
        return ""
    cached = cache_path(output_dir, address, chain_id)
    if cached is not None and cached.is_file():
        try:
            text = cached.read_text().strip()
        except OSError:
            text = ""
        if text.startswith("0x") and len(text) > 2:
            return text
    if skip_tools or not which("cast"):
        return ""
    cmd = ["cast", "code", address]
    url = rpc_url(chain_id)
    if url:
        cmd += ["--rpc-url", url]
    # `cast code` reads nothing from disk, so the cwd only has to exist. The
    # cache directory is the natural one: it is already this call's own.
    cwd = cached.parent if cached is not None else Path.cwd()
    try:
        cwd.mkdir(parents=True, exist_ok=True)
    except OSError:
        cwd = Path.cwd()
    result = run(cmd, cwd, timeout=60)
    code = (result.stdout or "").strip()
    if result.returncode != 0 or not code.startswith("0x") or len(code) <= 2:
        return ""
    if cached is not None:
        try:
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text(code)
        except OSError:
            pass
    return code


def acquisition_note(requested: int, resolved: int, *, skip_tools: bool = False) -> str:
    """Why fewer addresses resolved than were asked for. ``""`` when all did.

    "empty != clean" applied to acquisition: a composability graph with no
    neighbours because the RPC was unreachable looks exactly like a contract
    that composes with nothing.
    """
    missing = max(0, requested - resolved)
    if not requested or not missing:
        return ""
    if skip_tools:
        why = "skipped (--skip-tools)"
    elif not which("cast"):
        why = ("`cast` is not on PATH, so no address could be fetched "
               "(install foundry)")
    elif not rpc_url(0):
        why = ("no RPC endpoint is configured, so no address could be fetched "
               "(set AUDIT_CORE_RPC_<chainId>, AUDIT_CORE_RPC_URL or "
               "ETH_RPC_URL)")
    else:
        why = ("the RPC returned no code for them: either the address holds no "
               "code on that chain, or the endpoint refused the request")
    return (f"{missing} of {requested} deployed address(es) yielded no "
            f"bytecode: {why}. Their composition is UNKNOWN, not empty")
