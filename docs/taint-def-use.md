# Shared def-use / taint layer (#548)

A small, dependency-light library that Phase 3 detectors consume to answer one
question with more precision than regex proximity:

> Does a **tainted source** (a function parameter, an oracle / call return
> value, or an environment value like `msg.value`) actually **reach** a
> **sink** (an external call, a state write, or an arithmetic op) — following
> data flow through assignments and, crucially, **across internal
> function-call boundaries**?

Module: `src/audit_core/phases/p3_automated_triage/taint.py`
Tests:  `tests/test_taint.py`

This is **engine work**: the layer is reusable and self-contained. It is *not*
wired into any detector, the CLI, `scan_all`, or the MCP server yet — see
[Adoption](#adoption) for how a pass would opt in.

## Why

The existing p3 passes decide "is this dangerous" with regex shape matching and
*textual proximity* — e.g. an external call and a state write appearing in the
same function body. That is cheap but noisy:

* **False positives** — two tokens near each other need not be on the same data
  path. A constant local passed to `call{value: ...}` is not a tainted flow.
* **Missed inter-procedural bugs** — a tainted argument threaded through one or
  two helper functions into a sink is invisible to a single-body regex.

This layer replaces "the tokens are near each other" with "there is a real
def-use path", and follows that path across internal calls.

## Model

Same source model the rest of p3 uses: `sources: list[tuple[path, text]]`
(from `p1_fingerprinting.fork_delta.gather_sources`). Parsing is regex +
brace-matched function bodies (no compiler, no external tool), consistent with
`reentrancy_pass.py` and `oracle_scan.py`.

* `parse_functions(text, file) -> list[Function]` — the raw def-use surface:
  each `Function` exposes `params`, `return_names`, `mods`, `body`, plus
  `is_view` / `is_external` helpers.
* `TaintEngine(sources, max_depth=6)` — parses once; query many times.

## API

### Sources — what introduces taint

| Constructor            | Kind          | Meaning                                             |
| ---------------------- | ------------- | --------------------------------------------------- |
| `param("amount")`      | `parameter`   | the named function parameter                        |
| `any_param()`          | `parameter`   | *every* parameter of *every* function (each an entry)|
| `call_return(r"latestRoundData")` | `call_return` | value returned by a call whose text matches the regex |
| `env("msg.value")`     | `env`         | an environment expression (`msg.value`, `block.timestamp`, …) |

### Sinks — what consuming taint is dangerous

| Constructor                       | Kind            | Fires when a tainted value…                    |
| --------------------------------- | --------------- | ---------------------------------------------- |
| `external_call_sink()`            | `external_call` | reaches a `.call` / `.transfer` / `safeTransfer…` statement |
| `state_write_sink()`              | `state_write`   | is assigned to a contract state variable       |
| `arithmetic_sink()`               | `arithmetic`    | is used in `+ - * / % << >>`                    |
| `call_arg_sink(r"\.transfer\s*\(")` | `call_arg`    | is passed to any call matching the regex        |

`external_call_sink` / `state_write_sink` / `arithmetic_sink` take an optional
regex `pattern` that additionally constrains the sink statement.

### Queries

```python
from audit_core.phases.p3_automated_triage import taint as T

# One-shot (parses once internally):
paths = T.reaches(sources, T.param("amount"), T.external_call_sink())
# -> list[TaintPath]; empty list == no path (the negative case)

# Boolean form (short-circuits at the first path):
if T.reaches_any(sources, T.env("msg.value"), T.arithmetic_sink()):
    ...

# Reuse the engine across many questions on the same sources:
eng = T.TaintEngine(sources)
for fn in eng.functions():
    ...
oracle_flows = eng.reaches(T.call_return(r"latestRoundData"), T.state_write_sink())
```

### `TaintPath`

Each path returned describes one (entry function → sink statement) flow:

* `steps: tuple[TaintStep, ...]` — the function frames from source to sink.
* `functions -> list[str]` — the call chain, e.g. `["withdraw", "_settle"]`.
* `hops -> int` — internal call boundaries crossed (`0` = intra-procedural).
* `file`, `sink_line`, `sink_detail`; `str(path)` renders `file:line [chain] detail`.

## How propagation works

1. **Seeding.** For each source, the engine finds *entry* functions and their
   initial tainted variable set (a matching parameter; the LHS of an assignment
   whose RHS matches a `call_return` regex; or the `env` expression itself).
2. **Intra-procedural fixpoint.** Assignments `lhs = rhs` are scanned to a
   fixpoint: any `lhs` whose `rhs` references a tainted name becomes tainted.
   Tuple destructuring (`(, price, ,,) = …`) and indexed/member LHS
   (`balance[x]` taints `balance`) are handled.
3. **Return-value taint.** `y = helper(taintedArg)` taints `y` when `helper`
   returns a value derived from a tainted parameter (bounded recursion).
4. **Inter-procedural search.** For each internal call `callee(args)`, tainted
   arguments seed the callee's positional parameters and the search recurses
   into the callee (up to `max_depth` hops, cycle-guarded), looking for a sink
   in any frame.

## Limitations

Heuristic by design — favors zero dependencies and speed over soundness:

* **Positional argument mapping only.** Named-argument calls and default
  values are not modeled; overloads resolve to the first same-named function.
* **No aliasing / storage-pointer analysis.** `storage` references, `delegatecall`
  target state, and assembly are opaque.
* **State reads are not a taint source by default.** Cross-function flows
  through a shared state variable (write in A, read in B) are out of scope here;
  `reentrancy_pass.py` already covers that shape. A detector can approximate it
  by treating a state var as a `call_return`-style seed.
* **Line numbers for sinks are approximate** (function line + statement offset).
* **Same-file resolution.** Callee lookup is by short name across all loaded
  sources; contract-qualified dispatch and inheritance overrides are not
  resolved. False *negatives* are expected on heavy indirection; the layer aims
  to cut false *positives* without inventing flows.

## Adoption

Detectors keep their own *shape* logic (what pattern is interesting) and
delegate only the *reachability* question. Nothing is wired in yet — a pass
opts in by replacing a proximity check with a `reaches(...)` call. Sketch:

```python
# Instead of "external call and state write appear in the same body",
# confirm the tainted amount actually reaches the call:
from audit_core.phases.p3_automated_triage import taint as T

def confirm(sources):
    eng = T.TaintEngine(sources)
    return eng.reaches(T.any_param(), T.external_call_sink())
```

Intended consumers from the issue:

* **V4 hook settlement** — thread a pool-manager-supplied delta / hook parameter
  through the settlement helpers to confirm it reaches a `settle` / `take`
  external call, rather than flagging every hook that mentions one.
* **EIP-7702 storage collisions** — treat a delegate-supplied value as a taint
  source and check whether it reaches a state write that aliases the delegator's
  storage layout (the reachability half; layout comparison stays in that pass).
* **ERC-7540 lifecycle** — follow a requested `assets` / `shares` amount from a
  `requestDeposit` / `requestRedeem` entry point across the async claim helpers
  to the fulfilling transfer, to distinguish a real lifecycle path from
  incidental token movements.

Each consumer supplies its own source and sink specs; the layer provides the
parse-once engine and the inter-procedural reachability answer.
