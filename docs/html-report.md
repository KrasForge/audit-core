# HTML report

`render.py` produces Markdown by default; the `--html` flag on `report-write`
also emits a single, self-contained HTML file — a client-ready deliverable.

## What it does

Renders `report.json` to one HTML document with inline CSS (no external assets):

- an executive summary and system overview,
- a severity-distribution row (colored pills: critical / high / medium / low / informational),
- severity-colored finding cards (root cause, attack scenario, impact,
  recommendation, affected code, and a PoC block),
- an informationals list.

All user-supplied text is HTML-escaped, so a finding body can't inject markup.
The page is theme-aware (light/dark via `prefers-color-scheme`) and works fully
offline — no `src`/`href` to external hosts, no scripts.

## Commands

| Command | Purpose |
|---|---|
| `audit-core report-write <repo> --html` | Write `report.html` next to `report.json` (mirrors `--markdown`) |

## Output

`audit-output/p8_reporting/report.html` — open in any browser or hand to a
client. The renderer lives in `render.py`'s `render_html()` registry (parallel
to the Markdown `render()`), so other artefacts can gain HTML renderers the same
way.

## Notes

`--html` composes with `--markdown`: pass both to emit JSON, Markdown, and HTML
in one run. The renderer reads only `report.json`, so run `report-write` as usual
first.
