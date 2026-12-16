# Requirements, folio-a2l, increment 2

## User stories

**US-3.** As an automotive engineer, I want to export any analyzed A2L file into a standalone offline interactive HTML report with a visual SVG memory map, filterable symbol explorer, parameter detail drawer, hierarchy cross-links, and audit summary, so that I can inspect and share huge calibration files in any browser with zero network access.

**US-4.** As an automotive engineer, I want atomic Markdown, CSV, and JSON exporters with hostile-path and formula-injection protection, so that A2L summaries and symbol tables integrate safely into code reviews, spreadsheets, and CI pipelines without corrupting existing files.

## Requirements

### R-EXP-001 Standalone offline 8-section HTML structure

- **Story:** US-3
- **Statement:** When generating an HTML report from an analyzed A2L report, the system shall emit a single self-contained UTF-8 HTML document containing dark and light theme toggles, print rules, a sticky navigation table of contents, global search, all eight report sections, and zero external HTTP or HTTPS asset references.
- **Pass threshold:** 4/4 all-8-sections-present, zero-external-urls, theme-and-print-rules, and valid-closing-html cases
- **Negative control:** a mutant that injects an external CDN stylesheet URL or omits one of the eight report sections

### R-EXP-002 Inline SVG memory segment map

- **Story:** US-3
- **Statement:** When an analyzed A2L report contains memory segments or unmapped address clusters, the system shall render an inline SVG proportional memory map with per-box clip paths, address labels, symbol counts, overlap badges, and click-to-filter segment attributes, rendering a clean empty-state notice on reports with zero segments and zero unmapped clusters.
- **Pass threshold:** 3/3 segments-and-unmapped-svg, overlap-badge-present, and empty-segments-fallback cases
- **Negative control:** a mutant that omits per-box SVG clip paths or crashes on reports with zero memory segments

### R-EXP-003 HTML markup and embedded script XSS escaping

- **Story:** US-3
- **Statement:** If an analyzed A2L report contains HTML metacharacters, script closing tags, HTML comment openers, or Unicode line separators inside identifiers, descriptions, snippets, or audit messages, then the system shall HTML-escape all markup interpolations and escape script-breaking sequences inside embedded JSON payloads using strict finite JSON serialization.
- **Pass threshold:** 4/4 script-close-tag-escaped, html-angle-brackets-escaped, comment-and-u2028-escaped, and strict-json-payload cases
- **Negative control:** a mutant that emits unescaped closing script tags inside the embedded JSON payload or unescaped HTML tags in headings

### R-EXP-004 Interactive HTML explorer payload completeness

- **Story:** US-3
- **Statement:** When rendering an HTML report, the system shall embed complete structured report data covering segments, unmapped ranges, symbols with axes and raw snippets, groups, functions, conversion methods with lookup entries, record layouts, protocol descriptors, and audit findings together with inline client-side filtering, pagination, cross-link jump, and CSV or JSON slice export logic.
- **Pass threshold:** 4/4 full-payload-keys-verified, syntax-valid-inline-js, symbol-detail-and-snippets-present, and audit-and-hierarchy-present cases
- **Negative control:** a mutant that drops raw snippets or conversion table entries from the embedded HTML report payload

### R-EXP-005 Markdown report export

- **Story:** US-4
- **Statement:** When rendering a Markdown report from an analyzed A2L report, the system shall produce structured UTF-8 Markdown covering ECU identity, common and module parameters, memory segments, symbol kind breakdown, symbol table, group and function hierarchy summary, conversion methods and record layouts with orphan indicators, protocol and ASAP2 1.7 summary, and audit findings with pipe characters escaped in table cells.
- **Pass threshold:** 3/3 all-sections-present, pipe-character-escaped, and empty-report-clean cases
- **Negative control:** a mutant that leaves unescaped pipe characters inside Markdown table cells or omits the audit findings section

### R-EXP-006 CSV symbol table export with formula neutralization

- **Story:** US-4
- **Statement:** When rendering a CSV symbol table from an analyzed A2L report, the system shall emit RFC 4180 UTF-8 rows with the exact sixteen-column header and neutralize spreadsheet formula triggers starting with equals, plus, minus, at, tab, or carriage return in text columns by prepending a single quote, preserving valid signed numeric limit values.
- **Pass threshold:** 4/4 exact-16-column-header, formula-triggers-neutralized, signed-numeric-limits-preserved, and empty-symbols-header-only cases
- **Negative control:** a mutant that leaves leading equals formula cells unprefixed or alters negative numeric limits in limit columns

### R-EXP-007 Strict JSON report export

- **Story:** US-4
- **Statement:** When rendering a JSON report from an analyzed A2L report, the system shall serialize the full report structure as valid indented UTF-8 RFC 8259 JSON disallowing non-finite floating-point tokens and round-tripping identically through standard JSON parsing.
- **Pass threshold:** 3/3 valid-json-roundtrip, non-finite-disallowed, and all-top-level-keys-present cases
- **Negative control:** a mutant that omits the audit findings key or emits invalid JSON on non-finite floats

### R-EXP-008 Atomic file write safety

- **Story:** US-4
- **Statement:** When writing any exported report to disk, the system shall write UTF-8 bytes into a sibling temporary file in the destination directory, replace the destination atomically, and remove the temporary file without corrupting an existing destination file on write failure.
- **Pass threshold:** 3/3 atomic-create-no-temp-leftover, overwrite-existing-atomically, and write-failure-preserves-existing-and-cleans-temp cases
- **Negative control:** a mutant that leaves temporary files behind after failure or truncates the existing destination file directly before write completion

### R-EXP-009 Hostile output path and format rejection

- **Story:** US-4
- **Statement:** If an export output path is not a string or string path-like object, contains embedded NUL, C0, C1, or DEL control characters, points to an existing directory or symbolic link, or has a missing parent directory, or the requested format is unsupported, then the system shall raise `ValueError` or `FileNotFoundError` with exact supported format text `html, md, csv, json` for bad formats without modifying the filesystem.
- **Pass threshold:** 6/6 bytes-or-bad-type-path, control-char-path, directory-target, symlink-target, missing-parent-dir, and unsupported-format-exact-message cases
- **Negative control:** a mutant that overwrites a symbolic link target or omits the supported format list in the error message

### R-EXP-010 Unified export dispatcher

- **Story:** US-4
- **Statement:** When dispatching a report export by format name accepting `html`, `md`, `markdown`, `csv`, or `json` case-insensitively, the system shall invoke the corresponding renderer, write the output atomically, and return the resolved output path and exact written byte count.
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
