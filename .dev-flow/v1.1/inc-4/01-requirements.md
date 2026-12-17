# Requirements, folio-a2l, v1.1 increment 4

## User stories

**US-13.** As a calibration engineer sharing A2L analysis artifacts from an S-record or Intel HEX paired session, I want the offline HTML, Markdown, CSV, and JSON report exporters to include paired firmware coverage summaries and decoded raw and physical symbol values with full XSS and spreadsheet-formula safety, keeping unpaired exports 100% backward compatible with v1.0, so that stakeholders can inspect real ECU calibration values in any format.

## Requirements

### R-EXP-011 Paired firmware coverage and decoded values across Markdown, CSV, and JSON exports

- **Story:** US-13
- **Statement:** When a paired A2L report containing a firmware summary is exported to Markdown, CSV, or JSON, the system shall include a GFM-escaped Paired Firmware Summary section and FW Status, Value, and Raw Hex symbol columns in Markdown, emit 19-column CSV with formula-neutralized trailing `fw_status`, `raw_hex`, and `physical_value` columns using duplicate-safe symbol index lookup, serialize strict RFC 8259 JSON containing the complete firmware payload, leave the input report unmutated, and keep unpaired Markdown and 16-column CSV outputs byte-identical to v1.0.
- **Pass threshold:** 6/6 md-paired-summary-and-symbol-columns-escaped, csv-paired-19-cols-formula-neutralized-and-duplicate-safe, json-paired-strict-rfc8259-includes-firmware, unpaired-md-and-16col-csv-unchanged, dispatch-export-report-atomic-paired-all-formats, and input-report-unmutated cases
- **Negative control:** a mutant that omits the trailing `fw_status`, `raw_hex`, and `physical_value` CSV columns on paired reports or skips formula neutralization on decoded `physical_value`

### R-EXP-012 Paired firmware KPI banner, Symbol Explorer values, and Detail Drawer in offline HTML report

- **Story:** US-13
- **Statement:** When a paired A2L report containing a firmware summary is rendered into the standalone offline HTML report, the system shall embed the strict RFC 8259 Unicode-escaped firmware payload inside the report JSON, render an HTML-escaped Paired Firmware KPI banner in Executive Overview, display duplicate-safe decoded firmware values and status pills in the interactive Symbol Explorer table, filtered CSV download slice, and Symbol Detail Drawer with zero external URLs or inline event handlers and valid client JavaScript syntax, and keep unpaired HTML output free of firmware banners or extra symbol columns.
- **Pass threshold:** 6/6 html-paired-overview-banner-and-embedded-payload-escaped, html-paired-symbol-table-and-drawer-values-duplicate-safe, html-paired-js-valid-syntax-and-filtered-csv-slice, html-paired-xss-payload-and-zero-cdn-or-inline-handlers, html-unpaired-unchanged-8-cols-no-fw-banner, and input-report-unmutated cases
- **Negative control:** a mutant that drops the embedded `firmware` payload or omits HTML escaping on paired firmware metadata in the overview banner

## Slice

| Function | File | Requirements |
|---|---|---|
| render_markdown_report | src/folio_a2l/export_text.py | R-EXP-011 |
| render_csv_symbols | src/folio_a2l/export_text.py | R-EXP-011 |
| render_json_report | src/folio_a2l/export_text.py | R-EXP-011 |
| export_report | src/folio_a2l/export_text.py | R-EXP-011, R-EXP-012 |
| render_html_report | src/folio_a2l/export_html.py | R-EXP-012 |
