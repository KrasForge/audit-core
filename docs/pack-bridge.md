# Pack findings bridge

The non-EVM packs (Solana, Soroban, ink!, …) each run their own detectors and
emit a flat `<out>/<pack>/findings.json` — a list of
[`Finding`](../src/audit_core/solana/findings.py) records
(`detector` / `category` / `severity` / `confidence` / `message` / `file` /
`line` / `instruction`) — and then stop. The engine's severity-triage phase
(p7), by contrast, ingests `validated-findings.json`, the artefact the EVM p6
exploit-development phase produces.

The **findings bridge** closes that seam. It normalises any pack's
`findings.json` into a `validated-findings.json`-compatible payload so pack
findings flow through the reused **p7 → p10** pipeline (severity → report →
remediation → monitoring) unchanged.

## Module — `audit_core.pack_bridge`

```python
from audit_core.pack_bridge import bridge_findings

payload = bridge_findings(findings_json, pack="solana")
```

`bridge_findings(findings_json: dict, *, pack: str) -> dict` is a **pure**
function (no I/O). It returns:

```json
{
  "findings": [ /* normalised engine findings */ ],
  "discarded": [],
  "pack": "solana",
  "source": "pack-bridge",
  "findingCount": 2,
  "counts": {"critical": 0, "high": 1, "medium": 1, "low": 0, "info": 0}
}
```

### Field mapping

| pack Finding        | engine validated-finding | notes                                                        |
| ------------------- | ------------------------ | ------------------------------------------------------------ |
| `detector`          | `detector`, `source`, `sourceId` | provenance preserved verbatim                       |
| `category`          | `category`, `classification`, `title` | see severity/title mapping below            |
| `severity`          | `severity`, `classification` | normalised to engine Title-case (`High`/`Medium`/…)      |
| `confidence` (0..1) | `confidence`             | carried as provenance; p7 re-scores from evidence signals    |
| `message`           | `impact`, `message`      | one-line summary drives p7 impact/scope heuristics           |
| `file` / `line`     | `file` / `line`          | preserved                                                    |
| `instruction`       | `instruction`            | preserved (Anchor instruction, when applicable)              |
| —                   | `id`                     | synthesised `<pack>-<NNN>-<detector>` (stable, unique)       |
| —                   | `pack`                   | pack name, so origin survives into the report               |

### Severity fidelity

p7's automated prep derives a *typical severity* from a finding's
`classification`. To keep the pack's severity flowing through the pipeline, the
bridge picks a `classification` in the **same severity tier** as the pack
finding, refined by category keywords for a better label:

- `missing-signer-check` (high) → `insolvency` (High tier default)
- `governance-flashloan` (high) → `governance-capture`
- `oracle-validation` (medium) → `oracle-abuse`
- `dos-griefing` (medium) → `dos`

The original pack `severity` (normalised) and `category` are also preserved
verbatim, so nothing is lost even where the EVM classification vocabulary is an
imperfect fit for a pack-specific bug class.

### Title

The human `title` is resolved best-effort from the pack's taxonomy
(`audit_core.<pack>.taxonomy`) — e.g. `missing-signer-check` →
*"Missing signer check"*. If the pack module is unavailable the category id is
humanised instead, so the bridge stays pack-agnostic and never hard-depends on a
pack module.

### Confidence and PoC

The pack's numeric `confidence` is carried as provenance. p7 re-scores
confidence from evidence signals (PoC / root-cause / quantified impact); bridged
static-detector findings legitimately start with no PoC, so no PoC scaffold is
fabricated — the bridge deliberately omits the `poc` key (a truthy empty dict
would otherwise trip p7's `has_poc` / `realistic` heuristics).

## CLI — `pack-bridge`

```
audit-core pack-bridge <pack> --program <dir> [--output-dir <dir>]
```

Reads `<out>/<pack>/findings.json`, writes
`<out>/p6_exploit_development/validated-findings.json` (the artefact p7 actually
reads), and prints a summary:

```
$ audit-core pack-bridge solana --program ./my-program
pack-bridge: solana — 2 finding(s) [critical=0, high=1, medium=1, low=0, info=0]
  read:  .../audit-output/solana/findings.json
  wrote: .../audit-output/p6_exploit_development/validated-findings.json
```

`--output-dir` defaults to `<program>/audit-output`. After bridging, the standard
p7 commands consume the artefact with no extra flags:

```
audit-core pack-bridge solana --program ./my-program
audit-core severity-prep ./my-program        # → p7_severity_triage/severity-prep.json
audit-core severity-calibration ./my-program
audit-core severity-triage ./my-program
audit-core report-prep ./my-program          # p8 → p10 continue as usual
```

## MCP tool — `pack_bridge`

```
pack_bridge(pack: str, repo: str, output_dir: str | None = None)
```

Mirrors the CLI: reads `<out>/<pack>/findings.json` and writes the bridged
`validated-findings.json`, returning the payload. It slots in immediately before
the `severity_prep` tool so an agent can run
`pack_bridge → severity_prep → severity_calibration → …` for a non-EVM pack.
