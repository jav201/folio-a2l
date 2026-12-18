# folio-a2l v1.2 inc-4 graph

## Nodes

_build_atlas_zones
req: R-VAL-021
in: A2LReport report
out: list[_AtlasZone] zones
func: builds sorted declared and unmapped atlas zones with safe collection guards skipping None items and try-guarded unmapped mapping reads, collecting unmapped actionable overlap addresses strictly from unmapped symbols with positive non-bool overlap_count partitioned by `(module_name, address_extension)` when cluster metadata provides them so mapped, cross-module, clean bitfield, and alias-only symbols never trigger alert markers
module: src/folio_a2l/render.py
examples: (T-1) Module M0 mapped overlap at `0x20000000` plus Module M1 alias-only unmapped cluster at `0x20000000` plus `None` in symbols -> M1 unmapped zone has `overlap_count == 0` without raising

render_braille_atlas
req: R-VAL-021
in: A2LReport report; int width; Mapping[str, str] | None pal; int | None active_address = None; bool compact = False
out: list[Text] lines
func: renders 3 vertically aligned non-wrapping Braille Spatial Memory Atlas rows bounded strictly within clamped width 20..512 using scoped actionable-only overlap markers from _build_atlas_zones and omitting alert markers for alias-only or clean disjoint-bitfield reports
module: src/folio_a2l/render.py
examples: (T-2) report with 32 disjoint BIT_MASK flags and 1 INFO alias pair -> 3 bounded lines with zero `▲` alert markers at widths 20 and 60

_render_telemetry_lines
req: R-VAL-022
in: A2LReport report; int width; dict[str, str] pal
out: list[Text] lines
func: computes uncapped actionable overlap, informational alias, unmapped, and orphan counts including ORPHAN_COMPU_TAB via summarize_audit_metrics with safe inventory guards, picks the longest width-fitting audit row tier displaying informational aliases in neutral dim styling without alert coloring when actionable overlaps are zero, and stays bounded strictly within width cells
module: src/folio_a2l/dossier.py
examples: (T-3) alias-only report with 12 INFO aliases and 10 orphans at `width=40` -> telemetry fits unclipped showing `0` overlaps in dim style, `12` aliases in dim style, and `10` orphans

_format_symbol_line
req: R-VAL-022
in: SymbolReport sym; int width; dict[str, str] pal
out: Text line
func: formats one bounded top curve or map symbol line coloring its address by actionable overlap severity (`alert` for ERROR/legacy, `warn` for WARNING, `dim` for alias-only INFO or clean symbols)
module: src/folio_a2l/dossier.py
examples: (T-4) alias-only symbol (`overlap_count=0`, `overlap_severity="INFO"`) -> address styled with `pal["dim"]`, never `pal["alert"]`

render_dossier_for_path
req: R-VAL-022
in: object path; int width; Mapping[str, str] | None pal; int max_bytes = DEFAULT_MAX_A2L_BYTES
out: Text | None rendered
func: validates A2L path in a single fspath fetch, analyzes the file fault-isolated without importing Textual, renders the compact Option-B Dossier preview bounded to <= 36 lines and <= clamped width with actionable-only overlap telemetry and zero noise on clean bitfields
module: src/folio_a2l/dossier.py
examples: (T-5) local A2L with disjoint bitfields and INFO alias -> returns non-wrapping Text <= 36 lines with `0` overlaps and zero `alert` style spans

build_kpi_strip
req: R-VAL-023
in: A2LReport report; int width; Mapping[str, str] | None pal
out: list[Text] rows
func: renders the 2-row executive KPI strip bounded to clamped width using summarize_audit_metrics so uncapped actionable overlaps exclude ADDR_OVERLAP_ALIAS and SEGMENT_OVERLAP, displays neutral dim alias counts when present, counts ORPHAN_COMPU_TAB, and uses resolved host palette colors only
module: src/folio_a2l/widgets.py
examples: (T-6) report with 3 `ADDR_OVERLAP_ALIAS` and 1 `SEGMENT_OVERLAP` -> row 2 displays `▲0 OVL` in `ready` style and `≈3 alias` in `dim` style

build_tree_entries
req: R-VAL-023, R-VAL-025
in: A2LReport report; set[str] | frozenset[str] | None expanded_branches
out: list[TreeEntry] entries
func: constructs collapsible ASAP2 structural tree entries with safe sequence and None guards, computing valid finding count and severity token via summarize_audit_metrics so INFO-only reports style the Audit branch in neutral dim rather than warning amber and malformed None findings never crash mount
module: src/folio_a2l/widgets.py
examples: (T-7) alias-only report with 1 INFO `ADDR_OVERLAP_ALIAS` plus `None` entry -> Audit tree entry shows `! AUDIT (1)` with `color_token == "dim"`

filter_symbols
req: R-VAL-024
in: A2LReport report; str category = "ALL"; str query = ""; str scope_kind = ""; str scope_name = ""
out: list[SymbolReport] matched
func: filters symbols by category, case-insensitive query, and tree scope while excluding empty tokens, control-only tokens, and case-insensitive ALIAS_OVERLAP_CODES from the ISSUES category via _actionable_issue_codes
module: src/folio_a2l/widgets.py
examples: (T-8) report with `ADDR_OVERLAP_PARTIAL`, alias-only synthetic `ADDR_OVERLAP_ALIAS`, and empty `("",)` issue_codes -> `filter_symbols(rep, category="ISSUES")` returns only the partial-overlap symbol

render_param_card
req: R-VAL-024
in: SymbolReport sym; int width; Mapping[str, str] | None pal; int max_snippet_lines = 8
out: list[Text] lines
func: renders the bounded expanded parameter card surfacing sanitized module_name, `Mask: 0x{bm:04X}`, `Ext: 0x{ext:02X}`, non-DIRECT address_type, and unknown-size reason on a dedicated metadata row, coloring actionable issues by canonical severity including dual-severity MISSING_ADDR, and displaying alias-only INFO metadata in neutral dim style
module: src/folio_a2l/widgets.py
examples: (T-9) symbol with `bit_mask=0x00FF`, `address_extension=2`, `module_name="MOD_B"`, `overlap_severity="INFO"` -> dedicated metadata row shows `Mask: 0x00FF`, `Ext: 0x02`, `Mod: MOD_B`, and dim alias line with zero `alert` spans

_render_symbols_view
req: R-VAL-024
in: A2LReport report; int w; int h; dict[str, str] p; str sym_filter; str search_query; str scope_kind; str scope_name; int cursor_idx; SymbolReport | None active_sym; bool focused
out: tuple[list[Text], int] view_result
func: renders the windowed Symbols view bounded to w and h marking ERROR overlaps with alert `▲`, WARNING overlaps with warn `▲`, actionable non-overlap issues with severity-colored `!`, and INFO alias-only symbols with dim `≈`
module: src/folio_a2l/widgets.py
examples: (T-10) report with ERROR overlap, WARNING overlap, and INFO alias symbols -> rows display alert `▲`, warn `▲`, and dim `≈` respectively

_render_audit_view
req: R-VAL-023
in: A2LReport report; int w; int h; dict[str, str] p; int cursor_idx; bool focused
out: tuple[list[Text], int] view_result
func: renders the Integrity Audit view using summarize_audit_metrics and valid findings with highest-severity-rank bar coloring, widened >= 25-cell code columns at standard widths (`w >= 64`) so 20-to-25-character classified codes render unclipped, height-guarded width-adaptive uncapped totals and truncation status keeping `capped` visible at `w=64`, and non-clean empty-row notice when uncapped totals are non-zero
module: src/folio_a2l/widgets.py
examples: (T-11) report with `ADDR_OVERLAP_PARTIAL_MEAS` (25 chars) and `ADDR_OVERLAP_PARTIAL` (20 chars) at `w=90, h=40` -> both full code strings appear unclipped; empty rows with `total_overlap_pairs=5` emit no-rows notice instead of Clean A2L

render_center_view
req: R-VAL-023, R-VAL-024
in: A2LReport report; str section; int width; int height; Mapping[str, str] | None pal; str sym_filter = "ALL"; str search_query = ""; str scope_kind = ""; str scope_name = ""; int cursor_idx = 0; SymbolReport | None active_sym = None; bool focused = False
out: tuple[list[Text], int] view_result
func: dispatches the viewport-windowed center pane across overview, symbols, compu, layouts, protocol, and audit sections using updated actionable-versus-alias renderers strictly within clamped width and height
module: src/folio_a2l/widgets.py
examples: (T-12) `render_center_view(rep, "audit", 90, 40, pal)` -> full `ADDR_OVERLAP_PARTIAL_MEAS` code visible and bounded within 90x40

render_right_crossrefs
req: R-VAL-024
in: A2LReport report; SymbolReport | None active_sym; int width; Mapping[str, str] | None pal
out: list[Text] lines
func: renders the bounded right cross-reference dock resolving COMPU_METHOD, RECORD_LAYOUT, and MEMORY_SEGMENT with same-module/extension preference, coloring actionable conflict tags by canonical severity, rendering peers `< overlap_count` with severity-colored `▲` and peers `>= overlap_count` with neutral dim `≈` across mixed-peer and unmapped-alias symbols, and handling zero-peer overlaps without marking them clean
module: src/folio_a2l/widgets.py
examples: (T-13) mixed symbol (`overlap_count=1`, `overlap_severity="ERROR"`, `overlap_with=("BadPeer", "AliasPeer")`) -> `BadPeer` renders alert `▲` and `AliasPeer` renders dim `≈`; M1 symbol resolves M1 COMPU_METHOD/RECORD_LAYOUT/MEMORY_SEGMENT

A2LInspectorScreen._sync_active_symbol
req: R-VAL-025
in: A2LInspectorScreen self
out: None result
func: synchronizes active symbol selection in Symbols and Audit views over valid findings matching _render_audit_view, resolving Audit finding targets across multi-module reports by non-boolean `(name, address, line)` first, then `(name, address)`, `(name, line)`, and name-only fallback while skipping None entries
module: src/folio_a2l/screen.py
examples: (T-14) 2-module report with `DupSym` at `0x80000100` in M0 and `0x90000200` in M1 and Audit finding at `0x90000200` -> selecting that finding sets `_active_sym.address == 0x90000200`

A2LInspectorScreen._refresh_all
req: R-VAL-025
in: A2LInspectorScreen self
out: None result
func: refreshes modal header, actionable-vs-alias KPI strip, severity-accurate Audit tree branch, center view with unclipped audit codes, and responsive multi-module right cross-reference dock live across 120x34 and 150x44 viewports preserving host palette parity without mutating caller mappings
module: src/folio_a2l/screen.py
examples: (T-15) live Textual pilot at `150x44` on colliding A2L -> navigating to `AUDIT` renders full `ADDR_OVERLAP_PARTIAL_MEAS` unclipped and right dock shows exact active symbol
