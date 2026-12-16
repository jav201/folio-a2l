# Requirements, folio-a2l, increment 2

## User stories

**US-3.** As an automotive engineer, I want to export any analyzed A2L file into a standalone offline interactive HTML report with a visual SVG memory map, filterable symbol explorer, parameter detail drawer, hierarchy cross-links, and audit summary, so that I can inspect and share huge calibration files in any browser with zero network access.

**US-4.** As an automotive engineer, I want atomic Markdown, CSV, and JSON exporters with hostile-path and formula-injection protection, so that A2L summaries and symbol tables integrate safely into code reviews, spreadsheets, and CI pipelines without corrupting existing files.

## Requirements

### R-EXP-001 Standalone offline 8-section HTML structure

- **Story:** US-3
- **Statement:** When generating an HTML report from an analyzed A2L report, the system shall emit a single self-contained UTF-8 HTML5 document containing dark and light theme toggles, print rules, a sticky navigation table of contents, global search, all eight report sections, and zero external HTTP or HTTPS URLs anywhere in emitted markup, styles, scripts, or inline SVG.
- **Pass threshold:** 4/4 all-8-sections-present, zero-http-or-https-urls, theme-and-print-rules, and valid-closing-html cases
- **Negative control:** a mutant that injects an external CDN stylesheet URL or omits one of the eight report sections

### R-EXP-002 Inline SVG memory segment map

- **Story:** US-3
- **Statement:** When an analyzed A2L report contains any number of memory segments or unmapped address clusters, the system shall render an inline HTML5 SVG proportional memory map with per-box clip paths, strictly positive box widths fitting inside the viewBox, address labels, symbol counts, overlap badges, and click-to-filter segment attributes, rendering a clean empty-state notice on reports with zero segments and zero unmapped clusters.
- **Pass threshold:** 4/4 segments-and-unmapped-svg, overlap-badge-present, many-segments-30-plus-bounded-positive-width, and empty-segments-fallback cases
- **Negative control:** a mutant that omits per-box SVG clip paths or crashes on reports with zero memory segments

### R-EXP-003 HTML markup, embedded JSON, and client-side DOM XSS escaping

- **Story:** US-3
- **Statement:** If an analyzed A2L report contains HTML metacharacters, script closing tags, HTML comment delimiters, or Unicode line separators inside identifiers, descriptions, snippets, or audit messages, then the system shall HTML-escape all server-rendered markup interpolations, Unicode-escape angle brackets and line separators inside strict RFC 8259 embedded JSON payloads, escape all five HTML characters in client-side DOM rendering, and forbid inline event-handler interpolation or A2L-sourced anchor URLs.
- **Pass threshold:** 5/5 script-close-and-comment-unicode-escaped-valid-json, html-angle-brackets-escaped, u2028-u2029-escaped, client-esc-five-chars, and zero-inline-event-handlers cases
- **Negative control:** a mutant that emits raw closing script tags inside the embedded JSON payload or unescaped HTML angle brackets in server-rendered headings

### R-EXP-004 Interactive HTML explorer payload and client-side export completeness

- **Story:** US-3
- **Statement:** When rendering an HTML report, the system shall embed complete structured report data covering segments, unmapped ranges, symbols with axes and raw snippets, groups, functions, conversion methods with lookup entries, record layouts, protocol descriptors, and audit findings together with syntactically valid inline client-side filtering, pagination, cross-link jump, and formula-neutralized CSV or JSON slice export logic.
- **Pass threshold:** 4/4 full-payload-keys-verified, syntax-valid-inline-js, symbol-detail-and-snippets-present, and client-csv-formula-neutralization-present cases
- **Negative control:** a mutant that drops raw snippets or conversion table entries from the embedded HTML report payload

### R-EXP-005 Markdown report export

- **Story:** US-4
- **Statement:** When rendering a Markdown report from an analyzed A2L report, the system shall produce structured UTF-8 Markdown covering ECU identity, common and module parameters, memory segments, symbol kind breakdown, symbol table, group and function hierarchy summary, conversion methods and record layouts with orphan indicators, protocol and ASAP2 1.7 summary, and audit findings with sanitized table cells escaping pipes and trailing backslashes without mutating the input report.
- **Pass threshold:** 4/4 all-sections-present, pipe-and-trailing-backslash-escaped, empty-report-clean, and input-report-not-mutated cases
- **Negative control:** a mutant that leaves unescaped pipe characters inside Markdown table cells or omits the audit findings section

### R-EXP-006 CSV symbol table export with formula neutralization

- **Story:** US-4
- **Statement:** When rendering a CSV symbol table from an analyzed A2L report, the system shall emit RFC 4180 CRLF-terminated UTF-8 rows with the exact sixteen-column header and neutralize spreadsheet formula triggers starting with equals, plus, minus, at, tab, carriage return, or newline including after leading whitespace by prepending a single quote, preserving valid finite signed numeric strings in limit columns.
- **Pass threshold:** 5/5 exact-16-column-header-and-crlf, direct-and-leading-space-formula-neutralized, finite-signed-numeric-limits-preserved, non-finite-and-formula-limits-neutralized, and empty-symbols-header-only cases
- **Negative control:** a mutant that leaves leading equals or space-prefixed formula cells unprefixed or alters valid negative numeric limits in limit columns

### R-EXP-007 Strict JSON report export

- **Story:** US-4
- **Statement:** When rendering a JSON report from an analyzed A2L report, the system shall coerce any non-finite floats to finite values through canonical dictionary serialization, disallow non-finite tokens with strict RFC 8259 encoding, and emit indented UTF-8 JSON round-tripping identically through standard JSON parsing.
- **Pass threshold:** 3/3 valid-json-roundtrip, non-finite-coerced-and-strict-rfc8259, and all-top-level-keys-present cases
- **Negative control:** a mutant that omits the audit findings key or skips finite-safe report serialization

### R-EXP-008 Atomic file write safety

- **Story:** US-4
- **Statement:** When writing any exported report to disk, the system shall validate and UTF-8 encode content before creating a bounded-prefix sibling temporary file in the destination directory, close the temporary handle prior to atomic replacement or error cleanup, and leave any existing destination file uncorrupted with zero leftover temporary files on write failure.
- **Pass threshold:** 4/4 atomic-create-no-temp-leftover, overwrite-existing-atomically, long-filename-temp-prefix-safe, and write-failure-preserves-existing-and-cleans-temp cases
- **Negative control:** a mutant that leaves temporary files behind after failure or truncates the existing destination file directly before write completion

### R-EXP-009 Hostile output path and format rejection

- **Story:** US-4
- **Statement:** If an export output path is not a string or string path-like object, is empty, ends with a path separator or dot segment, contains embedded NUL, C0, C1, or DEL control characters, points to an existing directory, symbolic link, or non-regular file, or has a missing or non-directory parent, or the requested format is non-string or unsupported, then the system shall raise `ValueError` or `FileNotFoundError` with exact supported format text `html, md, csv, json` for bad formats without modifying the filesystem.
- **Pass threshold:** 8/8 bad-type-or-bytes-path, control-char-path, trailing-slash-or-dot-leaf, directory-or-symlink-target, missing-parent-dir, file-as-parent-dir, non-string-format, and unsupported-format-exact-message cases
- **Negative control:** a mutant that overwrites a symbolic link target or omits the supported format list in the error message

### R-EXP-010 Unified export dispatcher

- **Story:** US-4
- **Statement:** When dispatching a report export by format name accepting `html`, `md`, `markdown`, `csv`, or `json` case-insensitively, the system shall validate the format and output path before rendering, invoke the corresponding exporter atomically without circular import errors, and return the resolved output path and exact written byte count.
- **Pass threshold:** 5/5 html-dispatch, md-and-markdown-dispatch, csv-dispatch, json-dispatch, and case-insensitive-dispatch cases
- **Negative control:** a mutant that rejects uppercase format names or returns zero instead of the exact written byte count

## Slice

| Function | File | Requirements |
|---|---|---|
| build_memory_svg | src/folio_a2l/export_html.py | R-EXP-002 |
| render_html_report | src/folio_a2l/export_html.py | R-EXP-001, R-EXP-002, R-EXP-003, R-EXP-004 |
| export_html_report | src/folio_a2l/export_html.py | R-EXP-001, R-EXP-008, R-EXP-009 |
| validate_output_path | src/folio_a2l/export_text.py | R-EXP-009 |
| atomic_write_text | src/folio_a2l/export_text.py | R-EXP-008, R-EXP-009 |
| render_markdown_report | src/folio_a2l/export_text.py | R-EXP-005 |
| render_csv_symbols | src/folio_a2l/export_text.py | R-EXP-006 |
| render_json_report | src/folio_a2l/export_text.py | R-EXP-007 |
| export_markdown_report | src/folio_a2l/export_text.py | R-EXP-005, R-EXP-008, R-EXP-009 |
| export_csv_symbols | src/folio_a2l/export_text.py | R-EXP-006, R-EXP-008, R-EXP-009 |
| export_json_report | src/folio_a2l/export_text.py | R-EXP-007, R-EXP-008, R-EXP-009 |
| export_report | src/folio_a2l/export_text.py | R-EXP-008, R-EXP-009, R-EXP-010 |
