# folio-a2l v1.0 inc-4 graph

## Nodes

render_modal_header
req: R-UI-001
in: A2LReport | None report; str filename; int width; Mapping[str, str] | None pal; bool export_open = False
out: Text header
func: builds a single non-wrapping modal header line bounded strictly within clamped width (20..512) using resolved host palette tokens without hardcoded white/black or markup parsing
module: src/folio_a2l/widgets.py
examples: (T-301) `render_modal_header(report, "demo.a2l", 120, pal)` -> `cell_len <= 120` containing `"A2L ANALYZER"` and `"demo.a2l"`

build_kpi_strip
req: R-UI-001
in: A2LReport report; int width; Mapping[str, str] | None pal
out: list[Text] rows
func: builds the compact 2-row executive KPI strip (version/project/counts on row 1, health overlaps/unmapped/orphans/XCP/parse_ms on row 2) with every row bounded strictly within clamped width using resolved host palette tokens
module: src/folio_a2l/widgets.py
examples: (T-302) `build_kpi_strip(report, 120, pal)` -> `len(rows) == 2`, both `cell_len <= 120`, row 1 has ASAP2 version and counts, row 2 has OVL and UNMAP badges

build_tree_entries
req: R-UI-002
in: A2LReport report; set[str] | frozenset[str] expanded_branches
out: list[TreeEntry] entries
func: constructs collapsible ASAP2 structural tree entries purely from A2LReport domain lists (PROJECT, MODULE, MEMORY_SEGMENT, SYMBOLS, GROUP, FUNCTION, COMPU_METHOD, RECORD_LAYOUT, IF_DATA XCP / ASAP2 1.7, AUDIT) expanding child items only for branches present in expanded_branches
module: src/folio_a2l/widgets.py
examples: (T-303) `build_tree_entries(report, {"sec:groups"})` -> includes group child entries with `scope_kind == "group"`; `build_tree_entries(report, set())` -> hides group children

render_asap2_tree
req: R-UI-002
in: Sequence[TreeEntry] entries; int selected_idx; int width; int height; Mapping[str, str] | None pal; bool focused = False
out: list[Text] lines
func: renders the ASAP2 tree header rule and scrollable viewport of tree entries highlighting selected_idx with host selected background, bounded strictly within width and height
module: src/folio_a2l/widgets.py
examples: (T-304) `render_asap2_tree(entries, 2, 30, 18, pal, focused=True)` -> every line `cell_len <= 30`, `len(lines) <= 18`

filter_symbols
req: R-UI-004, R-UI-002
in: A2LReport report; str category = "ALL"; str query = ""; str scope_kind = ""; str scope_name = ""
out: list[SymbolReport] matched
func: filters report.symbols deterministically by optional group/function/segment scope, category filter (ALL, CURVE/MAP, MEASUREMENT, AXIS_PTS, ISSUES), and case-insensitive substring query across symbol metadata and address
module: src/folio_a2l/widgets.py
examples: (T-305) `filter_symbols(report, category="CURVE/MAP", query="fuel")` -> returns only matching CURVE/MAP symbols containing `"fuel"` case-insensitively

render_param_card
req: R-UI-004
in: SymbolReport sym; int width; Mapping[str, str] | None pal; int max_snippet_lines = 8
out: list[Text] lines
func: renders the expanded parameter record (kind, address, length, datatype, unit, limits, COMPU_METHOD, RECORD_LAYOUT, segment, axes, groups, audit tags) and sanitized raw A2L snippet bounded strictly within width without markup parsing
module: src/folio_a2l/widgets.py
examples: (T-306) `render_param_card(sym, 72, pal)` -> every line `cell_len <= 72`, includes `sym.name`, `sym.compu_method`, and sanitized raw snippet lines

render_center_view
req: R-UI-003, R-UI-004, R-UI-008
in: A2LReport report; str section; int width; int height; Mapping[str, str] | None pal; str sym_filter = "ALL"; str search_query = ""; str scope_kind = ""; str scope_name = ""; int cursor_idx = 0; SymbolReport | None active_sym = None; bool focused = False
out: tuple[list[Text], int] rendered
func: renders the active center pane for overview (Braille Spatial Memory Atlas + Braille segment and composition bars), symbols (filterable stream + expanded parameter card + raw snippet), compu, layouts, protocol, or audit (Braille category bars + findings stream), returning bounded lines and item count
module: src/folio_a2l/widgets.py
examples: (T-307) `render_center_view(report, "overview", 80, 30, pal)` -> includes Braille glyphs `⣿`/`⣀` and every line `cell_len <= 80`; (T-308) `render_center_view(report, "audit", 80, 30, pal)` -> includes Braille category bars and audit findings

render_right_crossrefs
req: R-UI-005
in: A2LReport report; SymbolReport | None active_sym; int width; Mapping[str, str] | None pal
out: list[Text] lines
func: renders the right Cross-Refs dock showing active symbol COMPU_METHOD formula, RECORD_LAYOUT deposit, MEMORY_SEGMENT Braille occupancy bar, parent groups/functions, and audit tags (or report overview summary when active_sym is None) bounded strictly within width
module: src/folio_a2l/widgets.py
examples: (T-309) `render_right_crossrefs(report, sym, 32, pal)` -> every line `cell_len <= 32` containing `sym.compu_method`, `sym.record_layout`, and segment Braille bar

render_export_bar
req: R-UI-006
in: str selected_fmt; str target_path; str status_msg; str status_kind; int width; Mapping[str, str] | None pal
out: list[Text] lines
func: renders the 2-line Option-B non-blocking slide-down export bar showing HTML/MD/CSV/JSON format pills, sanitized output target path, and inline status confirmation or error message bounded strictly within width
module: src/folio_a2l/widgets.py
examples: (T-310) `render_export_bar("html", "/tmp/demo_report.html", "Exported 12.4K", "ok", 120, pal)` -> 2 lines each `cell_len <= 120`

render_status_footer
req: R-UI-001, R-UI-008
in: str section; str focused_pane; str sym_filter; str search_query; bool export_open; int width; Mapping[str, str] | None pal
out: Text footer
func: renders a single non-wrapping status footer line displaying active section, focus, filter/search indicators, and keyboard shortcuts bounded strictly within width
module: src/folio_a2l/widgets.py
examples: (T-311) `render_status_footer("symbols", "center", "CURVE/MAP", "rpm", False, 120, pal)` -> `cell_len <= 120` containing `"CURVE/MAP"` and `"[E] Export"`

A2LInspectorScreen
req: R-UI-001, R-UI-002, R-UI-003, R-UI-004, R-UI-005, R-UI-006, R-UI-007, R-UI-008
in: Path path; Mapping[str, str] | None pal = None; int max_bytes = 67108864; A2LReport | None report = None
out: A2LInspectorScreen screen
func: Textual ModalScreen[bool] implementing the approved B+C Remix A2L analyzer with host palette parity (Corgi/Darkside/Ledger), fault-isolated A2L loading, responsive right cross-refs dock folding below 132 cols, collapsible ASAP2 tree, filterable symbol/compu/layout/protocol/audit views, live search input, and non-blocking slide-down Export Bar
module: src/folio_a2l/screen.py
examples: (T-312) Pilot run of `A2LStandaloneApp(sample_a2l, pal=LEDGER)` at `150x44` shows right dock (`display == True`) and Ledger ground `#EAE2D0`, at `120x34` hides right dock (`display == False`), pressing `e` opens slide-down export bar, pressing `escape` closes export bar first then dismisses screen

A2LStandaloneApp
req: R-UI-007, R-CLI-004
in: Path path; Mapping[str, str] | None pal = None; int max_bytes = 67108864; A2LReport | None report = None
out: A2LStandaloneApp app
func: lightweight Textual App host that pushes A2LInspectorScreen on mount with the resolved palette and exits cleanly when the modal dismisses
module: src/folio_a2l/screen.py
examples: (T-313) Pilot run of `A2LStandaloneApp(missing_a2l)` mounts fault-isolated error banner and exits cleanly on `escape`

theme_palette_for_name
req: R-CLI-004, R-UI-007
in: str name
out: dict[str, str] palette
func: returns a fresh 12-token resolved palette dict for built-in theme names corgi, darkside, or ledger (case-insensitive), raising ValueError on unknown theme names
module: src/folio_a2l/cli.py
examples: (T-314) `theme_palette_for_name("ledger")["ground"]` -> `"#EAE2D0"`; `theme_palette_for_name("bogus")` -> raises `ValueError`

default_export_path
req: R-CLI-002
in: Path input_path; str fmt
out: Path output_path
func: derives a deterministic default output path beside input_path (`<stem>_report.html`, `<stem>_report.md`, `<stem>_symbols.csv`, `<stem>_report.json`), raising ValueError on unsupported format
module: src/folio_a2l/cli.py
examples: (T-315) `default_export_path(Path("/tmp/ecu.a2l"), "csv")` -> `Path("/tmp/ecu_symbols.csv")`

format_cli_summary
req: R-CLI-001
in: A2LReport report
out: str text
func: formats a concise multi-line sanitized UTF-8 terminal summary of the analyzed A2L report without ANSI control or raw untrusted escape leakage
module: src/folio_a2l/cli.py
examples: (T-316) `format_cli_summary(report)` -> contains sanitized `report.filename`, `report.asap2_version`, segment/symbol/finding counts

build_json_summary
req: R-CLI-003
in: A2LReport report
out: dict[str, Any] summary
func: builds a strict RFC 8259 JSON-safe summary dictionary containing filename, asap2_version, project_name, module_name, size_bytes, line_count, segment_count, symbol_count, group_count, function_count, compu_method_count, record_layout_count, finding_count, severity_counts, code_counts, kind_counts, and has_xcp
module: src/folio_a2l/cli.py
examples: (T-317) `json.dumps(build_json_summary(report), allow_nan=False)` -> valid RFC 8259 JSON with exact computed counts

main
req: R-CLI-001, R-CLI-002, R-CLI-003, R-CLI-004
in: Sequence[str] | None argv = None
out: int exit_code
func: standalone CLI entry point supporting default summary, --format {html,md,csv,json} --out, --json-summary, --max-bytes, and lazy --tui --theme {corgi,darkside,ledger} with sanitized error reporting, UTF-8 stream handling, and zero textual import on headless runs
module: src/folio_a2l/cli.py
examples: (T-318) `main(["ecu.a2l", "--format", "html", "--out", "out.html"])` -> writes HTML atomically and returns `0`; (T-319) `main(["missing.a2l"])` -> prints sanitized stderr diagnostic with no traceback and returns `1`
