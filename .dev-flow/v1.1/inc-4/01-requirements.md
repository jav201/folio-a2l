# Requirements, folio-a2l, v1.1 increment 4

## User stories

**US-13.** As a calibration engineer sharing A2L analysis artifacts from an S-record or Intel HEX paired session, I want the offline HTML, Markdown, CSV, and JSON report exporters to include paired firmware coverage summaries and decoded raw and physical symbol values with full XSS and spreadsheet-formula safety, keeping unpaired exports 100% backward compatible with v1.0, so that stakeholders can inspect real ECU calibration values in any format.

## Requirements

### R-EXP-011 Paired firmware coverage and decoded values across Markdown, CSV, and JSON exports

- **Story:** US-13
- **Statement:** When a paired A2L report containing a firmware summary is exported to Markdown, CSV, or JSON, the system shall include a GFM-escaped Paired Firmware Summary section (stripping Unicode line separators and handling empty or malformed firmware fields safely) and FW Status, Value, and Raw Hex symbol columns in Markdown, emit 19-column CSV (including header-only output on empty symbol lists) with formula-neutralized trailing `fw_status`, `raw_hex`, and `physical_value` columns using duplicate-safe symbol index lookup, serialize strict RFC 8259 JSON containing the complete firmware payload, leave the input report unmutated, and keep unpaired Markdown and 16-column CSV outputs byte-identical to v1.0.
- **Pass threshold:** 6/6 md-paired-summary-and-symbol-columns-escaped-u2028-safe, csv-paired-19-cols-formula-neutralized-duplicate-and-empty-safe, json-paired-strict-rfc8259-includes-firmware, duck-typed-and-empty-firmware-safe, unpaired-md-and-16col-csv-unchanged-and-atomic-dispatch, and input-report-unmutated cases
- **Negative control:** a mutant that omits the trailing `fw_status`, `raw_hex`, and `physical_value` CSV columns on paired reports or skips formula neutralization on decoded `physical_value`

### R-EXP-012 Paired firmware KPI banner, Symbol Explorer values, and Detail Drawer in offline HTML report

- **Story:** US-13
- **Statement:** When a paired A2L report containing a firmware summary is rendered into the standalone offline HTML report, the system shall embed a strict RFC 8259 Unicode-escaped firmware object inside the report JSON (normalizing empty or duck-typed firmware safely), render an HTML-escaped Paired Firmware KPI banner in Executive Overview using theme CSS variables, display duplicate-safe and prototype-safe decoded firmware values and closed-allowlist status pills in the interactive Symbol Explorer table, 19-column formula-neutralized filtered CSV download slice, and Symbol Detail Drawer without polluting downloaded JSON with internal index keys, emit zero template external URLs or inline event handlers with valid client JavaScript syntax, and keep unpaired HTML output free of firmware banners or extra symbol columns.
- **Pass threshold:** 6/6 html-paired-overview-banner-and-embedded-payload-normalized, html-paired-symbol-table-drawer-duplicate-index0-and-prototype-safe, html-paired-js-valid-syntax-no-origidx-json-leak-and-19col-csv-slice, html-paired-xss-allowlist-pills-and-zero-cdn-or-inline-handlers, html-unpaired-unchanged-8-cols-no-fw-banner, and input-report-unmutated cases
- **Negative control:** a mutant that drops the embedded `firmware` payload or omits HTML escaping on paired firmware metadata in the overview banner

## Slice

| Function | File | Requirements |
|---|---|---|
| render_markdown_report | src/folio_a2l/export_text.py | R-EXP-011 |
| render_csv_symbols | src/folio_a2l/export_text.py | R-EXP-011 |
| render_json_report | src/folio_a2l/export_text.py | R-EXP-011 |
| export_report | src/folio_a2l/export_text.py | R-EXP-011, R-EXP-012 |
| render_html_report | src/folio_a2l/export_html.py | R-EXP-012 |
