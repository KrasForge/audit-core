# Project config (`.audit-core.toml`)

Removes repetitive flags by letting a repo set its own defaults. Precedence is
always **CLI flag > config file > built-in default**, and the file is optional —
a missing or malformed `.audit-core.toml` is treated as empty, never an error.

Loaded from the repo root with the stdlib `tomllib` (3.11+, no new dependency).

## Keys

```toml
output-dir = "audit-output"      # default output directory for every command

[coverage]
low-branch = 40.0                # branch-coverage threshold (%)

[tools]
allow = ["slither", "aderyn"]    # only run these external tools
deny  = ["mythril"]              # never run these external tools
```

All keys are optional.

## How it applies

- **`output-dir`** becomes the default output directory for every subcommand.
  An explicit `--output-dir` (or positional `output`) still overrides it.
- **`coverage.low-branch`** and the **`tools` allow/deny** lists are exposed via
  `audit_core.config` (`coverage_threshold`, `tool_enabled`) for the phases that
  consume them; deny always wins, and a non-empty allow-list restricts to its
  members.

## Commands

| Command | Purpose |
|---|---|
| `audit-core --config <path> <cmd>` | Use a config file at a non-default location |
| `audit-core config` (alias `cfg`) | Print the resolved config as JSON |
| MCP `load_config` | Return the parsed config for a repo |

## Notes

The config file is discovered in the current working directory (the repo root),
or at the explicit `--config` path. It influences defaults only — every value
can still be overridden per-invocation on the CLI.
