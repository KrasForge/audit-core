# Files

- [Artifacts and their contracts](artifacts.md) - Where audit-core writes its output, how artifacts are read and written, how missing input is made visible, and how validate, doctor and the run manifest check a finished run.
- [Logic layer](logic-layer.md) - The declarative and formal parts of audit-core, from the Solidity frontend over Datalog rules and abstract interpretation to SpecIR properties, design model checking and the Logos solvers.
- [Architecture overview](overview.md) - The layers of audit-core, how one finding travels from detection to report, what is deterministic and what the agent decides, and a glossary.
- [CLI and MCP tool surfaces](tool-surfaces.md) - How the command line and the MCP server expose the same analysis, how set_phase narrows the tool list per session, what terse mode returns, and how the HTTP server decides who may call.
