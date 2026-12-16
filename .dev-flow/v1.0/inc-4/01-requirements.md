# Requirements, folio-a2l, increment 4

## User stories

**US-7.** As a `folio` user inspecting an `.a2l` file in depth, I want an interactive host-themed Textual analyzer screen implementing the approved B+C Remix — a compact two-row executive KPI strip, a collapsible ASAP2 structural tree, a filterable center stream with Braille dot-matrix gauges, expanded parameter records, and raw A2L snippets, a right cross-reference dock that folds cleanly on narrow terminals, and a non-blocking slide-down export bar — so that I can explore every ECU symbol, memory segment, conversion, layout, protocol setting, and audit finding without leaving the terminal.

**US-8.** As an embedded calibration engineer working in terminals or CI pipelines, I want a standalone `folio-a2l` command-line tool that summarizes `.a2l` files, exports HTML, Markdown, CSV, or JSON reports atomically, outputs machine-readable JSON summaries, and optionally launches the interactive analyzer screen without importing Textual during headless batch commands.

## Requirements

### R-UI-001 Compact two-row executive KPI strip and modal chrome

- **Story:** US-7
- **Statement:** When the analyzer screen or header renderer formats top-level A2L telemetry for an analyzed report, the system shall render a single-line modal header and a two-row executive KPI strip bounded strictly within the available cell width using resolved host palette colors without hardcoded black or white, displaying ASAP2 version, project and module names, byte order, segment, symbol, hierarchy, conversion, and layout counts, overlap and unmapped audit badges, and XCP protocol summary without parsing untrusted markup.
- **Pass threshold:** 5/5 header-and-two-row-kpi-content, width-bounded-at-120-and-150, untrusted-markup-and-u2028-safe, all-three-host-palettes-no-bw, and empty-report-safe cases
- **Negative control:** a mutant that omits the second health KPI row or exceeds the clamped row width at 120 columns

### R-UI-002 Collapsible ASAP2 structural tree navigation

- **Story:** US-7
- **Statement:** When building or navigating the ASAP2 structural tree from an analyzed report, the system shall construct root project and module branches together with domain sections for memory segments, groups, functions, conversion methods, record layouts, XCP protocol, ASAP2 1.7 advanced blocks, and audit findings, allowing branch expand and collapse toggles and section selection that routes the center view and scopes symbol lists to the selected group or function.
- **Pass threshold:** 5/5 tree-built-from-domain-lists, branch-expand-collapse-toggle, section-routing-switches-center-view, group-or-function-scoping, and width-bounded-entries cases
- **Negative control:** a mutant that freezes branch collapse state or ignores selected tree section routing

### R-UI-003 Overview and audit Braille dot-matrix gauges

- **Story:** US-7
- **Statement:** When rendering the Overview or Integrity Audit center view for an analyzed report, the system shall display the Braille spatial memory atlas and proportional Braille dot-matrix bars for memory segment density, symbol kind composition, and audit finding categories strictly within the center viewport cell width using resolved host palette colors.
- **Pass threshold:** 4/4 overview-atlas-and-segment-braille-bars, composition-braille-bars, audit-category-braille-bars, and narrow-width-bounded cases
- **Negative control:** a mutant that omits Braille dot-matrix bars from the Overview or Audit views

### R-UI-004 Filterable symbol stream, expanded parameter record, and raw A2L snippet

- **Story:** US-7
- **Statement:** When displaying the Symbols view in the center pane, the system shall support cycling category filters across all, curves and maps, measurements, axes, and audited issues plus case-insensitive substring search across symbol names, descriptions, and units, rendering the active symbol's expanded parameter record and sanitized raw A2L snippet strictly within viewport width without executing markup.
- **Pass threshold:** 5/5 category-filter-cycling, case-insensitive-search, expanded-parameter-record-fields, sanitized-raw-snippet, and empty-filter-match-fallback cases
- **Negative control:** a mutant that ignores the active search query or omits the expanded parameter record and raw snippet

### R-UI-005 Responsive right cross-reference dock folding below 132 columns

- **Story:** US-7
- **Statement:** When the analyzer screen mounts or resizes across wide and narrow terminal viewports, the system shall display the right cross-reference dock showing the active symbol's conversion method, record layout, segment occupancy Braille bar, parent groups, functions, and audit tags at widths of 132 columns or greater, and hide the right dock at widths below 132 columns so the tree and center pane remain unclipped at 120x34.
- **Pass threshold:** 4/4 wide-150x44-shows-crossrefs, narrow-120x34-hides-dock, dynamic-resize-toggles-dock, and active-symbol-crossref-content cases
- **Negative control:** a mutant that keeps the right dock visible at 120 columns or omits conversion and layout cross-references at 150 columns

### R-UI-006 Non-blocking slide-down export bar and safe atomic export

- **Story:** US-7
- **Statement:** When the user toggles the export shortcut inside the analyzer screen, the system shall reveal a non-blocking slide-down export bar below the header supporting HTML, Markdown, CSV, and JSON report exports via atomic file writes without blocking dismissal or destroying selection state, displaying a sanitized confirmation or error status line without raising unhandled exceptions on bad output paths.
- **Pass threshold:** 5/5 toggle-hidden-and-visible, export-html-md-csv-json-atomic, preserves-selection-state, bad-output-path-sanitized-error, and escape-closes-bar-before-screen cases
- **Negative control:** a mutant that crashes the screen on an unwritable output path or dismisses the entire screen instead of closing the open export bar

### R-UI-007 Full host palette parity and fault-isolated A2L loading

- **Story:** US-7
- **Statement:** When the analyzer screen is instantiated via the plugin hook or standalone runner with any host palette including Corgi, Darkside, or Light Ledger, the system shall validate and apply all surface and foreground colors from the resolved host palette without mutating caller mappings or hardcoding literal black or white, and display a sanitized dismissible error state without raising exceptions on missing, unreadable, or oversize A2L files.
- **Pass threshold:** 5/5 plugin-open-screen-returns-modal-screen, corgi-darkside-ledger-surface-parity, host-palette-unmutated, missing-or-oversize-a2l-error-state, and keyboard-dismiss-returns-cleanly cases
- **Negative control:** a mutant that mutates the caller palette mapping or crashes on mount for a missing or oversize A2L file

### R-UI-008 Keyboard navigation across panes, search, and conversion, layout, and protocol views

- **Story:** US-7
- **Statement:** When the user drives the analyzer screen via keyboard bindings, the system shall support cursor movement, pane focus switching between tree and center stream, section views for conversions, record layouts, and XCP or ASAP2 1.7 protocol blocks, live search bar toggling without capturing dismissal unexpectedly, and clean screen dismissal via Escape or quit shortcut.
- **Pass threshold:** 5/5 cursor-navigation-jk-arrows, tab-focus-switch, compu-layout-protocol-views, search-bar-toggle-and-esc, and quit-key-dismisses cases
- **Negative control:** a mutant that fails to switch views for conversions, layouts, or protocol sections or ignores the Escape dismissal binding

### R-CLI-001 Standalone CLI default summary and lazy Textual isolation

- **Story:** US-8
- **Statement:** When the standalone command-line entry point runs on a valid local A2L file without format or interactive flags, the system shall analyze the file, print a concise sanitized UTF-8 summary to standard output, exit with status code 0, and never import Textual, host, or sibling packages.
- **Pass threshold:** 4/4 valid-a2l-summary-stdout, exit-code-zero, sanitized-untrusted-metadata, and zero-textual-import-subprocess cases
- **Negative control:** a mutant that imports Textual at CLI module load time or exits non-zero on a valid A2L file

### R-CLI-002 Standalone CLI atomic report export for all four formats

- **Story:** US-8
- **Statement:** When the standalone command-line entry point receives a format option selecting HTML, Markdown, CSV, or JSON with an explicit or default output path, the system shall write the report atomically to the target path, print a sanitized confirmation including written byte count, and exit with status code 0.
- **Pass threshold:** 5/5 export-html-explicit-out, export-md-explicit-out, export-csv-explicit-out, export-json-explicit-out, and default-out-path-derivation cases
- **Negative control:** a mutant that fails to create the requested export file or ignores the requested format option

### R-CLI-003 Standalone CLI strict JSON summary output and size limit option

- **Story:** US-8
- **Statement:** When the standalone command-line entry point receives the JSON summary flag or an explicit byte size limit, the system shall emit strict RFC 8259 JSON summary metrics to standard output without NaN or Infinity tokens and enforce the positive integer byte limit during A2L loading.
- **Pass threshold:** 4/4 json-summary-valid-rfc8259, json-summary-required-keys, max-bytes-enforced-on-oversize, and invalid-max-bytes-rejected cases
- **Negative control:** a mutant that omits required metric keys from JSON summary output or ignores the byte size limit

### R-CLI-004 Standalone CLI error sanitization and optional TUI launch delegation

- **Story:** US-8
- **Statement:** If the standalone command-line entry point receives a missing, unreadable, oversize, or non-regular A2L file, an invalid output path, or the interactive TUI launch flag with a theme name, then the system shall emit sanitized diagnostic text without raw Python tracebacks and return exit code 1 on runtime failures, and lazily construct and run the standalone TUI application with the selected theme palette on interactive launch.
- **Pass threshold:** 5/5 missing-file-exit-1-no-traceback, invalid-out-path-exit-1, control-chars-sanitized-in-stderr, tui-flag-lazily-runs-app-with-theme, and invalid-cli-arg-exit-2 cases
- **Negative control:** a mutant that returns exit code 0 on a missing input file or fails to delegate interactive TUI launch with the chosen palette

## Slice

| Function | File | Requirements |
|---|---|---|
| build_kpi_strip | src/folio_a2l/widgets.py | R-UI-001 |
| render_modal_header | src/folio_a2l/widgets.py | R-UI-001 |
| build_tree_entries | src/folio_a2l/widgets.py | R-UI-002 |
| render_asap2_tree | src/folio_a2l/widgets.py | R-UI-002 |
| filter_symbols | src/folio_a2l/widgets.py | R-UI-004, R-UI-002 |
| render_param_card | src/folio_a2l/widgets.py | R-UI-004 |
| render_center_view | src/folio_a2l/widgets.py | R-UI-003, R-UI-004, R-UI-008 |
| render_right_crossrefs | src/folio_a2l/widgets.py | R-UI-005 |
| render_export_bar | src/folio_a2l/widgets.py | R-UI-006 |
| render_status_footer | src/folio_a2l/widgets.py | R-UI-001, R-UI-008 |
| A2LInspectorScreen | src/folio_a2l/screen.py | R-UI-001, R-UI-002, R-UI-003, R-UI-004, R-UI-005, R-UI-006, R-UI-007, R-UI-008 |
| A2LStandaloneApp | src/folio_a2l/screen.py | R-UI-007, R-CLI-004 |
| theme_palette_for_name | src/folio_a2l/cli.py | R-CLI-004, R-UI-007 |
| default_export_path | src/folio_a2l/cli.py | R-CLI-002 |
| format_cli_summary | src/folio_a2l/cli.py | R-CLI-001 |
| build_json_summary | src/folio_a2l/cli.py | R-CLI-003 |
| main | src/folio_a2l/cli.py | R-CLI-001, R-CLI-002, R-CLI-003, R-CLI-004 |
