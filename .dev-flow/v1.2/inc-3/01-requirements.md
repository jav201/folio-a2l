# Requirements, folio-a2l v1.2, increment 3

## User stories

**US-17.** As an automotive calibration engineer, I want offline HTML, Markdown, CSV, JSON reports and the standalone CLI to surface exact uncapped overlap and parse totals, distinguish actionable conflicts from informational aliases with ASD-STE100 finding text, and offer optional strict exit gating for CI pipelines, so that exported artifacts and automation reflect the 4-tier audit policy without false alarms.

## Requirements

### R-VAL-016 Classified overlap totals and severity styling in offline HTML reports

- **Story:** US-17
- **Statement:** When rendering an offline HTML report from an analyzed or synthetic A2L report, the system shall embed normalized severity and code counts plus exact uncapped overlap, alias, parse-error, symbol, and truncation totals in the report metadata payload, display actionable overlap counts separately from informational alias counts in overview cards, sidebar badges, and server-and-client-rendered audit summaries, style error-tier, warning-tier, and informational findings distinctly across symbol tables, drawers, and audit views without coloring informational aliases as alerts, scope SVG unmapped overlap badges strictly to matching unmapped actionable symbols without leaking mapped or cross-module overlaps, format and escape symbol bitmask, extension, overlap-severity, and unknown-size details safely without boolean coercion or DOM injection, and preserve zero external URLs and complete HTML and JSON escaping.
- **Pass threshold:** 8/8 uncapped-meta-payload-totals, kpi-toc-and-actionable-vs-alias-display, client-js-severity-styling-no-red-alias, svg-scoped-unmapped-badge-excludes-mapped-and-aliases, drawer-v12-metadata-escaped-no-bool-hex, audit-summary-server-and-empty-state, client-csv-and-ovl-filter-safe, and xss-and-offline-invariants-preserved cases
- **Negative control:** a mutant that colors informational alias codes with alert pill styling or leaks mapped cross-module overlaps onto clean unmapped SVG clusters

### R-VAL-017 Uncapped audit totals and actionable conflict reporting in text and JSON exporters

- **Story:** US-17
- **Statement:** When rendering Markdown, CSV, or JSON reports from an analyzed or synthetic A2L report, the system shall display exact uncapped overlap pair, alias pair, overlap symbol, alias symbol, parse-error, and severity counts plus sanitized single-line ASD-STE100 finding messages free of Unicode line separators and accurate truncation status in Markdown without emitting empty tables or mutating the input report, preserve the exact 16-column formula-neutralized CSV symbol table excluding informational alias codes and boolean addresses, and emit strict RFC 8259 JSON retaining all uncapped report totals and extended symbol fields.
- **Pass threshold:** 7/7 markdown-uncapped-totals-and-severity-summary, markdown-truncation-callout-including-segment-cap, markdown-cell-escaping-u2028-and-readonly, markdown-empty-rows-with-nonzero-totals, csv-exact-16-columns-actionable-only-no-bool-hex, json-uncapped-totals-strict-rfc8259, and synthetic-legacy-overlap-fallback cases
- **Negative control:** a mutant that omits uncapped overlap and alias totals from the Markdown audit summary or leaks informational alias codes into the CSV issues column

### R-VAL-018 Standalone CLI summary parity with classified overlaps and uncapped totals

- **Story:** US-17
- **Statement:** When formatting or printing the standalone CLI summary for an analyzed or synthetic A2L report, the system shall report exact uncapped actionable overlap counts distinctly from informational alias counts alongside normalized severity counts, unmapped counts, orphan counts including orphan conversion tables, and truncated parse-error totals in sanitized single-line UTF-8 output free of Unicode line separators without importing Textual or host packages.
- **Pass threshold:** 5/5 cli-summary-actionable-vs-alias-counts, cli-summary-uncapped-truncated-totals, cli-summary-orphan-tab-counted, cli-summary-legacy-overlap-fallback, and cli-summary-sanitized-u2028-no-textual cases
- **Negative control:** a mutant that counts only exact legacy ADDR_OVERLAP findings in the CLI summary audit line or merges informational aliases into actionable overlap counts

### R-CLI-003 Standalone CLI strict JSON summary output with uncapped audit telemetry and bounded size limit

- **Story:** US-17
- **Statement:** When the standalone command-line entry point receives the JSON summary flag or a positive bounded byte size limit up to 1 GiB, the system shall emit strict RFC 8259 JSON summary metrics carrying all required core counts, fixed severity count keys, code counts, kind counts, and exact non-negative uncapped overlap, alias, parse-error, and overlap-symbol totals without NaN or Infinity tokens and enforce the byte size limit during A2L loading.
- **Pass threshold:** 5/5 json-summary-valid-rfc8259-and-uncapped-keys, json-summary-capped-report-exact-totals, json-summary-hostile-nonfinite-coerced-nonneg, max-bytes-enforced-on-oversize, and invalid-or-overflow-max-bytes-exit-2 cases
- **Negative control:** a mutant that omits uncapped overlap or alias total keys from JSON summary output or lets a huge byte limit cause an unhandled overflow error

### R-VAL-019 Optional strict audit exit gating in standalone CLI

- **Story:** US-17
- **Statement:** When the standalone command-line entry point runs with the optional strict audit flag on a readable A2L file, the system shall emit the requested summary, JSON summary, or exported report file first, return exit code 0 on reports holding only clean or informational findings, return exit code 3 with a sanitized single-line ASD-STE100 error diagnostic citing exact error and warning counts on reports holding at least one error or warning finding, and reject strict mode combined with the interactive TUI flag with exit code 2 without importing Textual.
- **Pass threshold:** 7/7 default-non-strict-exits-0-with-errors, strict-clean-and-info-only-exits-0, strict-warning-exits-3-after-summary, strict-error-exits-3-after-export-written, strict-json-summary-stdout-valid-exit-3, strict-stderr-sanitized-exact-counts, and strict-plus-tui-conflict-exit-2-no-textual cases
- **Negative control:** a mutant that exits 0 under strict mode when warnings or errors exist or exits non-zero under strict mode for INFO-only alias findings

### R-VAL-020 Shared classified audit-metric aggregation without circular imports

- **Story:** US-17
- **Statement:** When aggregating audit metrics across exporters and the standalone CLI from any analyzed or synthetic A2L report, the system shall strip control, bidi, and Unicode line-separator characters from metric keys, guard against malformed collections, non-finding entries, and boolean or negative attributes, compute normalized severity counts, sorted code counts, exact uncapped overlap, alias, and parse-error totals, disjoint actionable versus alias symbol counts recognizing legacy issue-code overlaps, unmapped and orphan counts, and truncation state through one shared read-only helper without importing the audit engine or Textual and without mutating the input report.
- **Pass threshold:** 7/7 live-analyzed-report-exact-metrics, synthetic-legacy-overlap-and-issue-code-fallback, alias-only-zero-actionable-conflicts, truncated-report-flag-and-totals, hostile-iterables-nonfindings-bool-negative-safe, u2028-u2029-stripped-from-keys, and zero-circular-or-textual-imports cases
- **Negative control:** a mutant that misclassifies informational alias codes as actionable overlaps or leaves Unicode line separators in metric keys

## Slice

| Function | File | Requirements |
|---|---|---|
| summarize_audit_metrics | src/folio_a2l/export_text.py | R-VAL-016, R-VAL-017, R-VAL-018, R-CLI-003, R-VAL-020 |
| _append_audit_findings | src/folio_a2l/export_text.py | R-VAL-017, R-VAL-020 |
| render_markdown_report | src/folio_a2l/export_text.py | R-VAL-017 |
| render_csv_symbols | src/folio_a2l/export_text.py | R-VAL-017 |
| render_json_report | src/folio_a2l/export_text.py | R-VAL-017 |
| _build_payload | src/folio_a2l/export_html.py | R-VAL-016, R-VAL-020 |
| build_memory_svg | src/folio_a2l/export_html.py | R-VAL-016 |
| render_html_report | src/folio_a2l/export_html.py | R-VAL-016, R-VAL-020 |
| format_cli_summary | src/folio_a2l/cli.py | R-VAL-018, R-VAL-020 |
| build_json_summary | src/folio_a2l/cli.py | R-CLI-003, R-VAL-020 |
| _build_parser | src/folio_a2l/cli.py | R-VAL-019 |
| main | src/folio_a2l/cli.py | R-CLI-003, R-VAL-019 |
