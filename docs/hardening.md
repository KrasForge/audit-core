# What v2 guarantees

These rules hold in code, whatever the agent does. This page says what each one does, how to work with it, and
what it does not cover.

| Rule | Enforced by |
|---|---|
| An `apply` step without its input fails | `prerequisites.py` |
| Secrets are removed before a file is written | `artifact_io.py`, `artifact_redaction.py` |

## An apply step fails without its input

Every `apply_*` tool checks that its input exists and is valid. If not, it raises
`MissingPrerequisiteArtifactError`, the CLI exits non-zero, and the message names the command to run first.
