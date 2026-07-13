---
description: Export triaged findings as SARIF 2.1.0 for GitHub code scanning / CI (audit-core export_sarif)
argument-hint: <path-to-target-repo>
---

Export the audit findings as SARIF using the **audit-core** MCP tools.

**Target repo:** $ARGUMENTS (ask if empty). Reads the triage/static-analysis artifacts; writes `audit-output/findings.sarif`.

Run `export_sarif`. It maps `triaged-findings.json` / `static-analysis.json` → SARIF 2.1.0 (`ruleId` = detector / DASP category, `level` = severity, `locations` = file + region, `message` = finding title). Run it **after** triage (`/triage`) or severity calibration (`/severity`) so the findings exist.

Report the path to `findings.sarif` and the count exported. Uploading it lights the findings up in GitHub code scanning, VS Code, and CI annotations.
