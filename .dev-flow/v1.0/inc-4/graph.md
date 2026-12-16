# folio-a2l v1.0 inc-4 graph

## Nodes

render_modal_header
req: R-UI-001
in: A2LReport | None report; str filename; int width; Mapping[str, str] | None pal; bool export_open = False
out: Text header
func: builds a single non-wrapping modal header line reserving fixed right-side cell budget for action hints (`[E Export] [Esc Close]`) and clipping filename and project/module cleanly within clamped width (20..512) using resolved host palette tokens without hardcoded white/black or markup parsing
module: src/folio_a2l/widgets.py
examples: (T-301) `render_modal_header(report, "very_long_" * 15 + ".a2l", 120, pal)` -> `cell_len <= 120` containing `"A2L ANALYZER"` and `"[E Export]"`

build_kpi_strip
req: R-UI-001
in: A2LReport report; int width; Mapping[str, str] | None pal
out: list[Text] rows
func: builds the compact 2-row executive KPI strip capping project/module and XCP labels and guarding non-finite parse_ms so counts and OVL/UNMAP audit badges stay visible at 120 cols within clamped width using resolved host palette tokens
module: src/folio_a2l/widgets.py
examples: (T-302) `build_kpi_strip(report, 120, pal)` -> `len(rows) == 2`, both `cell_len <= 120`, row 1 has ASAP2 version and counts, row 2 has OVL and UNMAP badges

build_tree_entries
req: R-UI-002
in: A2LReport report; set[str] | frozenset[str] | None expanded_branches
out: list[TreeEntry] entries
func: constructs collapsible ASAP2 structural tree entries purely from A2LReport domain lists using index-disambiguated unique keys (`seg:<idx>:<name>`, `grp:<idx>:<name>`, `fn:<idx>:<name>`), setting `expandable=False` when empty, and routing segment/group/function children to scoped Symbols view
module: src/folio_a2l/widgets.py
examples: (T-303) `build_tree_entries(report, {"sec:groups"})` -> includes unique group child entries with `scope_kind == "group"`; `build_tree_entries(report, None)` -> hides all branch children

render_asap2_tree
req: R-UI-002
in: Sequence[TreeEntry] entries; int selected_idx; int width; int height; Mapping[str, str] | None pal; bool focused = False
out: list[Text] lines
func: clamps width/height/selected_idx and renders the ASAP2 tree header rule plus O(height) windowed entries highlighting selected_idx with host selected background bounded strictly within clamped width and height
module: src/folio_a2l/widgets.py
examples: (T-304) `render_asap2_tree(entries, 2, 30, 18, pal, focused=True)` -> every line `cell_len <= 30`, `len(lines) <= 18`

filter_symbols
req: R-UI-004, R-UI-002
in: A2LReport report; str category = "ALL"; str query = ""; str scope_kind = ""; str scope_name = ""
out: list[SymbolReport] matched
func: filters report.symbols deterministically by optional segment/group/function scope (invalid scope ignored), category filter (invalid falls back to ALL), and case-insensitive substring query across symbol metadata and address
module: src/folio_a2l/widgets.py
examples: (T-305) `filter_symbols(report, category="CURVE/MAP", query="fuel")` -> returns only matching CURVE/MAP symbols containing `"fuel"` case-insensitively

render_param_card
req: R-UI-004
in: SymbolReport sym; int width; Mapping[str, str] | None pal; int max_snippet_lines = 8
out: list[Text] lines
func: clamps width and max_snippet_lines (0..24) and renders the expanded parameter record plus sanitized raw A2L snippet in O(L) time bounded strictly within width without markup parsing
module: src/folio_a2l/widgets.py
examples: (T-306) `render_param_card(sym, 72, pal)` -> every line `cell_len <= 72`, includes `sym.name`, `sym.compu_method`, and sanitized raw snippet lines

render_center_view
req: R-UI-003, R-UI-004, R-UI-008
in: A2LReport report; str section; int width; int height; Mapping[str, str] | None pal; str sym_filter = "ALL"; str search_query = ""; str scope_kind = ""; str scope_name = ""; int cursor_idx = 0; SymbolReport | None active_sym = None; bool focused = False
out: tuple[list[Text], int] rendered
func: clamps width/height/cursor_idx (unknown section falls back to overview) and renders O(height) viewport-windowed center pane for overview (Braille atlas + Braille segment/composition bars), symbols (windowed stream + param card + raw snippet), compu, layouts, protocol, or audit (Braille category bars + findings), returning bounded lines and item count
module: src/folio_a2l/widgets.py
examples: (T-307) `render_center_view(report, "overview", 80, 30, pal)` -> includes Braille glyphs `⣿`/`⣀` and every line `cell_len <= 80`; (T-308) `render_center_view(report, "audit", 80, 30, pal)` -> includes Braille category bars and audit findings

render_right_crossrefs
req: R-UI-005
in: A2LReport report; SymbolReport | None active_sym; int width; Mapping[str, str] | None pal
out: list[Text] lines
func: clamps width and renders the right Cross-Refs dock showing active symbol COMPU_METHOD formula, RECORD_LAYOUT deposit, MEMORY_SEGMENT Braille occupancy bar, capped parent groups/functions/overlap peers (`<= 6` each with `+N more`), and audit tags (total `<= 48` lines) bounded strictly within width
module: src/folio_a2l/widgets.py
examples: (T-309) `render_right_crossrefs(report, sym, 32, pal)` -> every line `cell_len <= 32`, `len(lines) <= 48`, containing `sym.compu_method`, `sym.record_layout`, and segment Braille bar

render_export_bar
req: R-UI-006
in: str selected_fmt; str target_path; str status_msg; str status_kind; int width; Mapping[str, str] | None pal
out: list[Text] lines
func: clamps width, normalizes invalid format/status_kind, and renders the 2-line Option-B non-blocking slide-down export bar with non-colliding `[H] HTML [M] MD [C] CSV [X] JSON` + `[W] Write [P] Path` pills, sanitized output target path, and inline status message bounded strictly within width
module: src/folio_a2l/widgets.py
examples: (T-310) `render_export_bar("html", "/tmp/demo_report.html", "Exported 12.4K", "ok", 120, pal)` -> 2 lines each `cell_len <= 120` containing `[X] JSON` and `[W]`

render_status_footer
req: R-UI-001, R-UI-008
in: str section; str focused_pane; str sym_filter; str search_query; bool export_open; int width; Mapping[str, str] | None pal
out: Text footer
func: clamps width and renders a single non-wrapping status footer line displaying active section, focus, filter/search indicators, and unshifted lowercase keyboard shortcuts bounded strictly within width
module: src/folio_a2l/widgets.py
examples: (T-311) `render_status_footer("symbols", "center", "CURVE/MAP", "rpm", False, 120, pal)` -> `cell_len <= 120` containing `"CURVE/MAP"` and `"[e] Export"`

A2LInspectorScreen
req: R-UI-001, R-UI-002, R-UI-003, R-UI-004, R-UI-005, R-UI-006, R-UI-007, R-UI-008
in: object path; Mapping[str, str] | None pal = None; int max_bytes = 67108864; A2LReport | None report = None
out: A2LInspectorScreen screen
func: Textual ModalScreen[bool] implementing the approved B+C Remix A2L analyzer with host palette parity (Corgi/Darkside/Ledger including Input placeholders), fault-isolated A2L loading, real focusable `#a2l-tree`/`#a2l-center` panes, responsive `#a2l-right` dock folding below 132 cols, Input-guarded non-colliding bindings, editable Slide-Down Export Bar refusing None report cleanly, and dismissing with True iff any export succeeded
module: src/folio_a2l/screen.py
examples: (T-312) Pilot run of `A2LStandaloneApp(sample_a2l, pal=LEDGER)` at `150x44` shows right dock (`display == True`) and Ledger ground `#EAE2D0`, at `120x34` hides right dock (`display == False`), pressing `e` opens slide-down export bar without breaking `j`/`k`, exporting sets dismiss result to `True`, and `escape` closes open bars before dismissing

A2LStandaloneApp
req: R-UI-007, R-CLI-004
in: object path; Mapping[str, str] | None pal = None; int max_bytes = 67108864; A2LReport | None report = None
out: A2LStandaloneApp app
func: lightweight Textual App host that pushes A2LInspectorScreen on mount with the resolved palette and exits cleanly when the modal dismisses
module: src/folio_a2l/screen.py
examples: (T-313) Pilot run of `A2LStandaloneApp(missing_a2l)` mounts fault-isolated error banner and exits cleanly on `escape`

theme_palette_for_name
req: R-CLI-004, R-UI-007
in: str name
out: dict[str, str] palette
func: returns a fresh 12-token resolved palette dict for built-in theme names corgi, darkside, or ledger (case-insensitive), raising ValueError on unknown or non-str theme names
module: src/folio_a2l/cli.py
examples: (T-314) `theme_palette_for_name("ledger")["ground"]` -> `"#EAE2D0"`; `theme_palette_for_name("bogus")` -> raises `ValueError`

default_export_path
req: R-CLI-002
in: Path input_path; str fmt
out: Path output_path
func: validates input_path (rejecting empty/dot/control/trailing-sep) and fmt against SUPPORTED_EXPORT_FORMATS (normalizing markdown to md), caps stem UTF-8 bytes <= 180, and returns deterministic output path beside input_path
module: src/folio_a2l/cli.py
examples: (T-315) `default_export_path(Path("/tmp/ecu.a2l"), "csv")` -> `Path("/tmp/ecu_symbols.csv")`; long 300-char stem capped `<= 255` filename bytes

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
func: builds a strict RFC 8259 JSON-safe summary dictionary carrying required metric keys, fixed ERROR/WARNING/INFO severity_counts keys, explicit has_xcp boolean, sanitized strings, and finite numbers
module: src/folio_a2l/cli.py
examples: (T-317) `json.dumps(build_json_summary(report), allow_nan=False)` -> valid RFC 8259 JSON with exact computed counts and `{"ERROR", "WARNING", "INFO"} <= set(summary["severity_counts"])`

main
req: R-CLI-001, R-CLI-002, R-CLI-003, R-CLI-004
in: Sequence[str] | None argv = None
out: int exit_code
func: standalone CLI entry point enforcing option conflict matrix and 1..1GiB max-bytes cap, catching SystemExit to always return int (0/1/2) with sanitized stderr and zero tracebacks, validating input path and theme before lazy --tui Textual import, and never importing textual on headless commands
module: src/folio_a2l/cli.py
examples: (T-318) `main(["ecu.a2l", "--format", "html", "--out", "out.html"])` -> writes HTML atomically and returns `0`; (T-319) `main(["missing.a2l"])` -> prints sanitized stderr diagnostic with no traceback and returns `1`; (T-320) `main(["ecu.a2l", "--out", "x.html"])` -> returns `2`
